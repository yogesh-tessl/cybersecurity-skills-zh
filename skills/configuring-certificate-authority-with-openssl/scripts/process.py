#!/usr/bin/env python3
"""
使用 Python cryptography 库构建证书颁发机构。

构建完整的两级 CA 层级结构（根 CA + 中间 CA）
并以编程方式签发服务器/客户端证书。

依赖：
    pip install cryptography

用法：
    python process.py build-ca --output ./pki --org "我的组织"
    python process.py issue-cert --ca-dir ./pki --domain server.example.com --type server
    python process.py revoke --ca-dir ./pki --serial 1001
    python process.py generate-crl --ca-dir ./pki
"""

import os
import sys
import json
import argparse
import logging
import datetime
from pathlib import Path
from typing import Dict, Optional, List

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def generate_key(key_type: str = "rsa", key_size: int = 4096):
    """生成私钥。"""
    if key_type == "ecdsa":
        return ec.generate_private_key(ec.SECP384R1(), default_backend())
    return rsa.generate_private_key(
        public_exponent=65537, key_size=key_size, backend=default_backend()
    )


def save_key(key, path: Path, passphrase: Optional[str] = None):
    """将私钥保存为 PEM 文件。"""
    if passphrase:
        enc = serialization.BestAvailableEncryption(passphrase.encode())
    else:
        enc = serialization.NoEncryption()
    path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    ))


def save_cert(cert, path: Path):
    """将证书保存为 PEM 文件。"""
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def build_root_ca(
    output_dir: Path,
    organization: str,
    country: str = "US",
    validity_years: int = 20,
) -> Dict:
    """构建带自签名证书的根 CA。"""
    ca_dir = output_dir / "root-ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "certs").mkdir(exist_ok=True)
    (ca_dir / "private").mkdir(exist_ok=True)

    key = generate_key("rsa", 4096)
    save_key(key, ca_dir / "private" / "root-ca.key")

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} Root CA"),
    ])

    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_years * 365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA384(), default_backend())
    )

    save_cert(cert, ca_dir / "certs" / "root-ca.crt")

    # 初始化序列号跟踪器
    (ca_dir / "serial.json").write_text(json.dumps({"next_serial": 1001}))
    (ca_dir / "index.json").write_text(json.dumps({"certificates": []}))

    logger.info(f"根 CA 已创建：{ca_dir}")
    return {
        "type": "root-ca",
        "subject": subject.rfc4514_string(),
        "key_path": str(ca_dir / "private" / "root-ca.key"),
        "cert_path": str(ca_dir / "certs" / "root-ca.crt"),
        "serial_number": hex(cert.serial_number),
        "valid_until": cert.not_valid_after_utc.isoformat(),
    }


def build_intermediate_ca(
    output_dir: Path,
    organization: str,
    country: str = "US",
    validity_years: int = 10,
) -> Dict:
    """构建由根 CA 签署的中间 CA。"""
    root_dir = output_dir / "root-ca"
    int_dir = output_dir / "intermediate-ca"
    int_dir.mkdir(parents=True, exist_ok=True)
    (int_dir / "certs").mkdir(exist_ok=True)
    (int_dir / "private").mkdir(exist_ok=True)

    root_key_data = (root_dir / "private" / "root-ca.key").read_bytes()
    root_key = serialization.load_pem_private_key(root_key_data, password=None, backend=default_backend())

    root_cert_data = (root_dir / "certs" / "root-ca.crt").read_bytes()
    root_cert = x509.load_pem_x509_certificate(root_cert_data, default_backend())

    int_key = generate_key("rsa", 4096)
    save_key(int_key, int_dir / "private" / "intermediate-ca.key")

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{organization} Intermediate CA"),
    ])

    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(int_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_years * 365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(int_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA384(), default_backend())
    )

    save_cert(cert, int_dir / "certs" / "intermediate-ca.crt")

    # 创建证书链文件
    chain = cert.public_bytes(serialization.Encoding.PEM) + root_cert.public_bytes(serialization.Encoding.PEM)
    (int_dir / "certs" / "ca-chain.crt").write_bytes(chain)

    # 初始化序列号和索引
    (int_dir / "serial.json").write_text(json.dumps({"next_serial": 2001}))
    (int_dir / "index.json").write_text(json.dumps({"certificates": [], "revoked": []}))

    logger.info(f"中间 CA 已创建：{int_dir}")
    return {
        "type": "intermediate-ca",
        "subject": subject.rfc4514_string(),
        "key_path": str(int_dir / "private" / "intermediate-ca.key"),
        "cert_path": str(int_dir / "certs" / "intermediate-ca.crt"),
        "chain_path": str(int_dir / "certs" / "ca-chain.crt"),
        "serial_number": hex(cert.serial_number),
        "valid_until": cert.not_valid_after_utc.isoformat(),
    }


def issue_certificate(
    ca_dir: Path,
    domain: str,
    cert_type: str = "server",
    validity_days: int = 365,
    san_domains: Optional[List[str]] = None,
) -> Dict:
    """从中间 CA 签发证书。"""
    int_dir = ca_dir / "intermediate-ca"

    int_key_data = (int_dir / "private" / "intermediate-ca.key").read_bytes()
    int_key = serialization.load_pem_private_key(int_key_data, password=None, backend=default_backend())

    int_cert_data = (int_dir / "certs" / "intermediate-ca.crt").read_bytes()
    int_cert = x509.load_pem_x509_certificate(int_cert_data, default_backend())

    # 读取并更新序列号
    serial_data = json.loads((int_dir / "serial.json").read_text())
    serial_num = serial_data["next_serial"]
    serial_data["next_serial"] = serial_num + 1
    (int_dir / "serial.json").write_text(json.dumps(serial_data))

    # 生成终端实体密钥
    ee_key = generate_key("ecdsa")
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domain),
    ])

    san_list = [x509.DNSName(domain)]
    if san_domains:
        for d in san_domains:
            san_list.append(x509.DNSName(d))

    if cert_type == "server":
        eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
    elif cert_type == "client":
        eku = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])
    else:
        eku = x509.ExtendedKeyUsage([
            x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
        ])

    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(int_cert.subject)
        .public_key(ee_key.public_key())
        .serial_number(serial_num)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=True,
                key_cert_sign=False, crl_sign=False,
                content_commitment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(eku, critical=False)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(int_key.public_key()),
            critical=False,
        )
        .sign(int_key, hashes.SHA256(), default_backend())
    )

    certs_dir = int_dir / "certs" / "issued"
    certs_dir.mkdir(exist_ok=True)

    save_key(ee_key, certs_dir / f"{domain}.key")
    save_cert(cert, certs_dir / f"{domain}.crt")

    # 更新索引
    index_data = json.loads((int_dir / "index.json").read_text())
    index_data["certificates"].append({
        "serial": serial_num,
        "domain": domain,
        "type": cert_type,
        "issued": now.isoformat(),
        "expires": (now + datetime.timedelta(days=validity_days)).isoformat(),
        "status": "valid",
    })
    (int_dir / "index.json").write_text(json.dumps(index_data, indent=2))

    logger.info(f"已为 {domain} 签发 {cert_type} 证书（序列号：{serial_num}）")
    return {
        "domain": domain,
        "serial": serial_num,
        "type": cert_type,
        "key_path": str(certs_dir / f"{domain}.key"),
        "cert_path": str(certs_dir / f"{domain}.crt"),
        "chain_path": str(int_dir / "certs" / "ca-chain.crt"),
        "valid_until": cert.not_valid_after_utc.isoformat(),
    }


def revoke_certificate(ca_dir: Path, serial: int, reason: str = "unspecified") -> Dict:
    """按序列号吊销证书。"""
    int_dir = ca_dir / "intermediate-ca"
    index_data = json.loads((int_dir / "index.json").read_text())

    reason_map = {
        "unspecified": x509.ReasonFlags.unspecified,
        "key_compromise": x509.ReasonFlags.key_compromise,
        "ca_compromise": x509.ReasonFlags.ca_compromise,
        "affiliation_changed": x509.ReasonFlags.affiliation_changed,
        "superseded": x509.ReasonFlags.superseded,
        "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    }

    found = False
    for cert_entry in index_data["certificates"]:
        if cert_entry["serial"] == serial:
            cert_entry["status"] = "revoked"
            cert_entry["revoked_at"] = datetime.datetime.utcnow().isoformat()
            cert_entry["revocation_reason"] = reason
            found = True
            break

    if not found:
        raise ValueError(f"序列号为 {serial} 的证书未找到")

    if "revoked" not in index_data:
        index_data["revoked"] = []

    index_data["revoked"].append({
        "serial": serial,
        "revoked_at": datetime.datetime.utcnow().isoformat(),
        "reason": reason,
    })

    (int_dir / "index.json").write_text(json.dumps(index_data, indent=2))
    logger.info(f"已吊销序列号为 {serial} 的证书（原因：{reason}）")

    return {"serial": serial, "status": "revoked", "reason": reason}


def generate_crl(ca_dir: Path, validity_days: int = 30) -> Dict:
    """生成证书吊销列表（CRL）。"""
    int_dir = ca_dir / "intermediate-ca"

    int_key_data = (int_dir / "private" / "intermediate-ca.key").read_bytes()
    int_key = serialization.load_pem_private_key(int_key_data, password=None, backend=default_backend())

    int_cert_data = (int_dir / "certs" / "intermediate-ca.crt").read_bytes()
    int_cert = x509.load_pem_x509_certificate(int_cert_data, default_backend())

    index_data = json.loads((int_dir / "index.json").read_text())

    now = datetime.datetime.utcnow()
    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(int_cert.subject)
    builder = builder.last_update(now)
    builder = builder.next_update(now + datetime.timedelta(days=validity_days))

    reason_map = {
        "unspecified": x509.ReasonFlags.unspecified,
        "key_compromise": x509.ReasonFlags.key_compromise,
        "ca_compromise": x509.ReasonFlags.ca_compromise,
        "superseded": x509.ReasonFlags.superseded,
        "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    }

    for entry in index_data.get("revoked", []):
        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(entry["serial"])
            .revocation_date(datetime.datetime.fromisoformat(entry["revoked_at"]))
            .add_extension(
                x509.CRLReason(reason_map.get(entry.get("reason", "unspecified"), x509.ReasonFlags.unspecified)),
                critical=False,
            )
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(int_key, hashes.SHA256(), default_backend())

    crl_path = int_dir / "crl" / "intermediate.crl"
    crl_path.parent.mkdir(exist_ok=True)
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))

    logger.info(f"已生成包含 {len(index_data.get('revoked', []))} 个已吊销证书的 CRL")
    return {
        "crl_path": str(crl_path),
        "revoked_count": len(index_data.get("revoked", [])),
        "next_update": (now + datetime.timedelta(days=validity_days)).isoformat(),
    }


def main():
    parser = argparse.ArgumentParser(description="证书颁发机构构建器")
    subparsers = parser.add_subparsers(dest="command")

    build = subparsers.add_parser("build-ca", help="构建完整 CA 层级结构")
    build.add_argument("--output", "-o", default="./pki", help="输出目录")
    build.add_argument("--org", required=True, help="组织名称")
    build.add_argument("--country", default="US", help="国家代码")

    issue = subparsers.add_parser("issue-cert", help="签发证书")
    issue.add_argument("--ca-dir", required=True, help="CA 目录")
    issue.add_argument("--domain", required=True, help="域名")
    issue.add_argument("--type", choices=["server", "client", "both"], default="server")
    issue.add_argument("--days", type=int, default=365, help="有效天数")
    issue.add_argument("--san", nargs="*", help="附加 SAN 域名")

    rev = subparsers.add_parser("revoke", help="吊销证书")
    rev.add_argument("--ca-dir", required=True, help="CA 目录")
    rev.add_argument("--serial", type=int, required=True, help="序列号")
    rev.add_argument("--reason", default="unspecified", help="吊销原因")

    crl = subparsers.add_parser("generate-crl", help="生成 CRL")
    crl.add_argument("--ca-dir", required=True, help="CA 目录")
    crl.add_argument("--days", type=int, default=30, help="CRL 有效天数")

    args = parser.parse_args()

    if args.command == "build-ca":
        output = Path(args.output)
        root = build_root_ca(output, args.org, args.country)
        intermediate = build_intermediate_ca(output, args.org, args.country)
        print(json.dumps({"root_ca": root, "intermediate_ca": intermediate}, indent=2))
    elif args.command == "issue-cert":
        result = issue_certificate(
            Path(args.ca_dir), args.domain, args.type, args.days, args.san
        )
        print(json.dumps(result, indent=2))
    elif args.command == "revoke":
        result = revoke_certificate(Path(args.ca_dir), args.serial, args.reason)
        print(json.dumps(result, indent=2))
    elif args.command == "generate-crl":
        result = generate_crl(Path(args.ca_dir), args.days)
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

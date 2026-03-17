#!/usr/bin/env python3
"""JWT 签名、验证和安全审计 Agent。"""

import json
import argparse
import base64
import hmac
import hashlib
import time
from datetime import datetime

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, utils
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


def b64url_encode(data):
    """Base64url 编码（不带填充）。"""
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(data):
    """Base64url 解码（恢复填充）。"""
    padding_needed = 4 - len(data) % 4
    if padding_needed != 4:
        data += "=" * padding_needed
    return base64.urlsafe_b64decode(data)


def create_jwt_hs256(payload, secret):
    """创建使用 HMAC-SHA256 签名的 JWT。"""
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = b64url_encode(json.dumps(header))
    payload_b64 = b64url_encode(json.dumps(payload))
    signing_input = f"{header_b64}.{payload_b64}"
    signature = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    sig_b64 = b64url_encode(signature)
    return f"{signing_input}.{sig_b64}"


def verify_jwt_hs256(token, secret):
    """验证 HS256 JWT 并返回声明。"""
    parts = token.split(".")
    if len(parts) != 3:
        return {"valid": False, "error": "无效的令牌格式"}
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}"
    expected_sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    actual_sig = b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        return {"valid": False, "error": "签名验证失败"}
    header = json.loads(b64url_decode(header_b64))
    payload = json.loads(b64url_decode(payload_b64))
    now = int(time.time())
    if payload.get("exp") and payload["exp"] < now:
        return {"valid": False, "error": "令牌已过期", "claims": payload}
    if payload.get("nbf") and payload["nbf"] > now:
        return {"valid": False, "error": "令牌尚未生效", "claims": payload}
    return {"valid": True, "header": header, "claims": payload}


def decode_jwt_unsafe(token):
    """解码 JWT（不验证），仅用于检查。"""
    parts = token.split(".")
    if len(parts) != 3:
        return {"error": "无效的令牌格式"}
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    return {"header": header, "payload": payload, "signature_present": len(parts[2]) > 0}


def audit_jwt_security(token):
    """审计 JWT 的常见安全漏洞。"""
    findings = []
    decoded = decode_jwt_unsafe(token)
    if "error" in decoded:
        return [{"issue": decoded["error"], "severity": "HIGH"}]
    header = decoded["header"]
    payload = decoded["payload"]

    alg = header.get("alg", "")
    if alg == "none":
        findings.append({"issue": "算法为 'none' - 未签名令牌",
                         "severity": "CRITICAL"})
    if alg == "HS256" and header.get("jwk"):
        findings.append({"issue": "对称算法的头部含有 JWK - 密钥注入风险",
                         "severity": "CRITICAL"})
    if alg in ("HS256", "HS384", "HS512"):
        findings.append({"issue": f"对称算法 {alg} - 共享密钥风险",
                         "severity": "MEDIUM",
                         "recommendation": "多方验证场景请使用 RS256 或 ES256"})

    if not payload.get("exp"):
        findings.append({"issue": "缺少过期声明（exp）", "severity": "HIGH"})
    else:
        exp = payload["exp"]
        now = int(time.time())
        if exp - now > 86400:
            findings.append({"issue": f"过期时间过长：{(exp - now) / 3600:.0f} 小时",
                             "severity": "MEDIUM"})
    if not payload.get("iss"):
        findings.append({"issue": "缺少签发者声明（iss）", "severity": "MEDIUM"})
    if not payload.get("aud"):
        findings.append({"issue": "缺少受众声明（aud）", "severity": "MEDIUM"})
    if not payload.get("iat"):
        findings.append({"issue": "缺少签发时间声明（iat）", "severity": "LOW"})
    if not payload.get("jti"):
        findings.append({"issue": "缺少 JWT ID（jti）- 重放攻击风险", "severity": "MEDIUM"})

    sensitive_keys = ["password", "secret", "ssn", "credit_card", "api_key"]
    for key in payload:
        if any(s in key.lower() for s in sensitive_keys):
            findings.append({"issue": f"声明中含有敏感数据：{key}",
                             "severity": "HIGH"})

    return findings


def generate_rsa_keypair():
    """生成用于 RS256 JWT 签名的 RSA 密钥对。"""
    if not HAS_CRYPTO:
        return {"error": "cryptography 库不可用"}
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return {"private_key": priv_pem, "public_key": pub_pem, "algorithm": "RS256"}


def main():
    parser = argparse.ArgumentParser(description="JWT 安全 Agent")
    parser.add_argument("--create", help="要签名为 JWT 的 JSON payload")
    parser.add_argument("--verify", help="要验证的 JWT 令牌")
    parser.add_argument("--audit", help="要审计漏洞的 JWT 令牌")
    parser.add_argument("--decode", help="要解码的 JWT 令牌（不验证）")
    parser.add_argument("--secret", default="change-me-secret", help="HMAC 密钥")
    parser.add_argument("--gen-keys", action="store_true", help="生成 RSA 密钥对")
    parser.add_argument("--output", default="jwt_report.json")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat(), "results": {}}

    if args.create:
        payload = json.loads(args.create)
        payload.setdefault("iat", int(time.time()))
        payload.setdefault("exp", int(time.time()) + 3600)
        token = create_jwt_hs256(payload, args.secret)
        report["results"]["token"] = token
        print(f"[+] JWT: {token[:50]}...")

    if args.verify:
        result = verify_jwt_hs256(args.verify, args.secret)
        report["results"]["verification"] = result
        print(f"[+] 有效: {result['valid']}")

    if args.audit:
        findings = audit_jwt_security(args.audit)
        report["results"]["audit"] = findings
        critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        print(f"[+] 审计: {len(findings)} 个发现，{critical} 个严重")

    if args.decode:
        decoded = decode_jwt_unsafe(args.decode)
        report["results"]["decoded"] = decoded
        print(f"[+] 算法: {decoded.get('header', {}).get('alg', 'unknown')}")

    if args.gen_keys:
        keys = generate_rsa_keypair()
        report["results"]["keys"] = keys
        print("[+] RSA-2048 密钥对已生成")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

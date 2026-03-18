#!/usr/bin/env python3
"""
Cosign 镜像来源管理器——使用 Sigstore Cosign 签署、验证和审计容器
镜像签名。
"""

import json
import subprocess
import sys
import argparse
from pathlib import Path


def run_cosign(args: list) -> dict:
    """执行 cosign 命令并返回输出。"""
    cmd = ["cosign"] + args
    result = subprocess.run(cmd, capture_output=True, text=True)
    return {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "returncode": result.returncode,
    }


def sign_image(image: str, key: str = None, annotations: dict = None, keyless: bool = False) -> bool:
    """对容器镜像进行签名。"""
    args = ["sign"]
    if key:
        args.extend(["--key", key])
    if keyless:
        args.append("--yes")
    if annotations:
        for k, v in annotations.items():
            args.extend(["-a", f"{k}={v}"])
    args.append(image)

    result = run_cosign(args)
    if result["returncode"] == 0:
        print(f"签名成功：{image}")
        return True
    else:
        print(f"签名失败：{result['stderr']}", file=sys.stderr)
        return False


def verify_image(image: str, key: str = None, identity: str = None,
                 issuer: str = None) -> dict:
    """验证容器镜像签名。"""
    args = ["verify"]
    if key:
        args.extend(["--key", key])
    if identity:
        args.extend(["--certificate-identity", identity])
    if issuer:
        args.extend(["--certificate-oidc-issuer", issuer])
    args.append(image)

    result = run_cosign(args)
    verified = result["returncode"] == 0

    signatures = []
    if verified and result["stdout"].strip():
        try:
            signatures = json.loads(result["stdout"])
        except json.JSONDecodeError:
            pass

    return {
        "image": image,
        "verified": verified,
        "signatures": signatures,
        "error": result["stderr"] if not verified else None,
    }


def verify_attestation(image: str, att_type: str, key: str = None,
                       identity: str = None, issuer: str = None) -> dict:
    """验证容器镜像上的证明（Attestation）。"""
    args = ["verify-attestation", "--type", att_type]
    if key:
        args.extend(["--key", key])
    if identity:
        args.extend(["--certificate-identity", identity])
    if issuer:
        args.extend(["--certificate-oidc-issuer", issuer])
    args.append(image)

    result = run_cosign(args)
    return {
        "image": image,
        "type": att_type,
        "verified": result["returncode"] == 0,
        "output": result["stdout"],
        "error": result["stderr"] if result["returncode"] != 0 else None,
    }


def audit_images(images: list, key: str = None, identity: str = None,
                 issuer: str = None) -> list:
    """批量审计多个镜像的有效签名。"""
    results = []
    for image in images:
        result = verify_image(image, key=key, identity=identity, issuer=issuer)
        results.append(result)
    return results


def generate_report(audit_results: list) -> str:
    """生成 Markdown 格式的审计报告。"""
    signed = sum(1 for r in audit_results if r["verified"])
    total = len(audit_results)

    report = f"""# 镜像签名审计报告

**镜像总数：** {total}
**已签名：** {signed}
**未签名：** {total - signed}

## 结果

| 镜像 | 已签名 | 签名数 | 错误 |
|-------|--------|------------|-------|
"""
    for r in audit_results:
        status = "是" if r["verified"] else "否"
        sig_count = len(r.get("signatures", []))
        error = r.get("error", "")[:50] if r.get("error") else "-"
        report += f"| `{r['image']}` | {status} | {sig_count} | {error} |\n"

    return report


def main():
    parser = argparse.ArgumentParser(description="Cosign 镜像来源管理器")
    subparsers = parser.add_subparsers(dest="command")

    sign_cmd = subparsers.add_parser("sign", help="对镜像进行签名")
    sign_cmd.add_argument("image", help="镜像引用")
    sign_cmd.add_argument("--key", help="签名密钥路径")
    sign_cmd.add_argument("--keyless", action="store_true", help="使用无密钥签名")
    sign_cmd.add_argument("--annotation", "-a", action="append", help="key=value 格式的注解")

    verify_cmd = subparsers.add_parser("verify", help="验证镜像签名")
    verify_cmd.add_argument("image", help="镜像引用")
    verify_cmd.add_argument("--key", help="公钥路径")
    verify_cmd.add_argument("--identity", help="证书身份")
    verify_cmd.add_argument("--issuer", help="OIDC 颁发者")

    audit_cmd = subparsers.add_parser("audit", help="批量审计多个镜像")
    audit_cmd.add_argument("--images-file", required=True, help="包含镜像引用的文件（每行一个）")
    audit_cmd.add_argument("--key", help="公钥路径")
    audit_cmd.add_argument("--identity", help="证书身份")
    audit_cmd.add_argument("--issuer", help="OIDC 颁发者")
    audit_cmd.add_argument("--report", help="输出报告路径")

    args = parser.parse_args()

    if args.command == "sign":
        annotations = {}
        if args.annotation:
            for a in args.annotation:
                k, v = a.split("=", 1)
                annotations[k] = v
        sign_image(args.image, key=args.key, annotations=annotations,
                  keyless=args.keyless)

    elif args.command == "verify":
        result = verify_image(args.image, key=args.key,
                            identity=args.identity, issuer=args.issuer)
        print(json.dumps(result, indent=2))
        sys.exit(0 if result["verified"] else 1)

    elif args.command == "audit":
        images = Path(args.images_file).read_text().strip().split("\n")
        results = audit_images(images, key=args.key,
                             identity=args.identity, issuer=args.issuer)
        report = generate_report(results)
        if args.report:
            Path(args.report).write_text(report)
            print(f"报告已写入 {args.report}")
        else:
            print(report)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""审计容器仓库镜像安全的代理：扫描、签名和 SBOM 生成。"""

import boto3
import subprocess
import json
import sys
import os
import argparse
from datetime import datetime


def scan_image_trivy(image, severity="HIGH,CRITICAL", output_format="json"):
    """使用 Trivy 扫描容器镜像漏洞。"""
    print(f"[*] 正在使用 Trivy 扫描 {image}...")
    cmd = ["trivy", "image", "--severity", severity, "--format", output_format, image]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if output_format == "json" and result.stdout:
            data = json.loads(result.stdout)
            total_vulns = 0
            for target in data.get("Results", []):
                vulns = target.get("Vulnerabilities", [])
                total_vulns += len(vulns)
                if vulns:
                    print(f"  目标: {target.get('Target', 'unknown')}: {len(vulns)} 个漏洞")
                    for v in vulns[:5]:
                        print(f"    [{v.get('Severity', '?')}] {v.get('VulnerabilityID', '?')} "
                              f"- {v.get('PkgName', '?')} {v.get('InstalledVersion', '?')}")
            print(f"[*] 共发现漏洞: {total_vulns} 个")
            return data
        else:
            print(result.stdout)
            return None
    except FileNotFoundError:
        print("  [-] Trivy 未安装。安装命令: brew install trivy")
        return None
    except subprocess.TimeoutExpired:
        print("  [-] 扫描超时")
        return None


def generate_sbom(image, output_format="spdx-json", output_file="sbom.json"):
    """使用 Syft 为容器镜像生成 SBOM。"""
    print(f"\n[*] 正在为 {image} 生成 SBOM...")
    cmd = ["syft", image, "-o", output_format]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.stdout:
            with open(output_file, "w") as f:
                f.write(result.stdout)
            data = json.loads(result.stdout)
            packages = data.get("packages", [])
            print(f"  [+] SBOM 已生成: {len(packages)} 个软件包")
            print(f"  [+] 已保存到 {output_file}")
            return data
        return None
    except FileNotFoundError:
        print("  [-] Syft 未安装。安装命令: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh")
        return None


def verify_image_signature(image, key_file=None):
    """使用 Cosign 验证镜像签名。"""
    print(f"\n[*] 正在验证 {image} 的签名...")
    cmd = ["cosign", "verify"]
    if key_file:
        cmd.extend(["--key", key_file])
    cmd.append(image)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            print(f"  [+] {image} 签名有效")
            return True
        else:
            print(f"  [-] 签名验证失败: {result.stderr.strip()}")
            return False
    except FileNotFoundError:
        print("  [-] Cosign 未安装")
        return None


def audit_ecr_repository(repo_name, region="us-east-1"):
    """审计 ECR 仓库的安全配置。"""
    ecr = boto3.client("ecr", region_name=region)
    findings = []
    try:
        scan_config = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]
        repo_uri = scan_config["repositoryUri"]
        print(f"\n[*] 正在审计 ECR 仓库: {repo_name}")
        print(f"  URI: {repo_uri}")

        img_scan = scan_config.get("imageScanningConfiguration", {})
        if not img_scan.get("scanOnPush", False):
            findings.append({"check": "scan_on_push", "status": "FAIL", "detail": "推送时扫描已禁用"})
            print("  [!] 推送时扫描: 已禁用")
        else:
            print("  [+] 推送时扫描: 已启用")

        mutability = scan_config.get("imageTagMutability", "MUTABLE")
        if mutability == "MUTABLE":
            findings.append({"check": "tag_immutability", "status": "FAIL", "detail": "标签可变（Tags are mutable）"})
            print("  [!] 标签不可变性: 可变（标签可被覆盖）")
        else:
            print("  [+] 标签不可变性: 不可变")

        try:
            lifecycle = ecr.get_lifecycle_policy(repositoryName=repo_name)
            print("  [+] 生命周期策略: 已配置")
        except ecr.exceptions.LifecyclePolicyNotFoundException:
            findings.append({"check": "lifecycle_policy", "status": "FAIL", "detail": "未配置生命周期策略"})
            print("  [!] 生命周期策略: 未配置")

        images = ecr.list_images(repositoryName=repo_name, filter={"tagStatus": "UNTAGGED"})
        untagged = len(images.get("imageIds", []))
        if untagged > 0:
            print(f"  [!] 未标记镜像数量: {untagged}")

    except ecr.exceptions.RepositoryNotFoundException:
        print(f"  [-] 仓库 '{repo_name}' 不存在")
    return findings


def get_ecr_scan_findings(repo_name, tag="latest", region="us-east-1"):
    """获取 ECR 镜像的漏洞扫描结果。"""
    ecr = boto3.client("ecr", region_name=region)
    try:
        response = ecr.describe_image_scan_findings(
            repositoryName=repo_name, imageId={"imageTag": tag},
        )
        findings = response.get("imageScanFindings", {})
        severity_counts = findings.get("findingSeverityCounts", {})
        print(f"\n[*] {repo_name}:{tag} 的 ECR 扫描结果")
        for sev, count in sorted(severity_counts.items()):
            print(f"  [{sev}] {count}")
        vuln_findings = findings.get("findings", [])
        for v in vuln_findings[:10]:
            print(f"  - {v.get('name', '?')}: {v.get('description', '')[:100]}")
        return findings
    except Exception as e:
        print(f"  [-] 错误: {e}")
        return {}


def full_audit(image, repo_name=None, region="us-east-1", output_dir="."):
    """执行完整的容器镜像安全审计。"""
    print("[*] 正在启动容器镜像安全审计...")
    os.makedirs(output_dir, exist_ok=True)
    report = {"audit_date": datetime.now().isoformat(), "image": image}

    scan_results = scan_image_trivy(image)
    report["trivy_scan"] = scan_results

    sbom_path = os.path.join(output_dir, "sbom.json")
    sbom = generate_sbom(image, output_file=sbom_path)
    report["sbom_packages"] = len(sbom.get("packages", [])) if sbom else 0

    sig_valid = verify_image_signature(image)
    report["signature_valid"] = sig_valid

    if repo_name:
        ecr_findings = audit_ecr_repository(repo_name, region)
        report["ecr_audit"] = ecr_findings

    report_path = os.path.join(output_dir, "container_security_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 完整报告已保存到 {report_path}")


def main():
    parser = argparse.ArgumentParser(description="容器仓库镜像安全代理")
    parser.add_argument("action", choices=["scan", "sbom", "verify", "ecr-audit", "ecr-findings", "full-audit"])
    parser.add_argument("--image", help="容器镜像引用")
    parser.add_argument("--repo", help="ECR 仓库名称")
    parser.add_argument("--tag", default="latest", help="ECR 扫描结果使用的镜像标签")
    parser.add_argument("--key", help="Cosign 公钥文件")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("-o", "--output", default=".")
    args = parser.parse_args()

    if args.action == "scan":
        scan_image_trivy(args.image)
    elif args.action == "sbom":
        generate_sbom(args.image)
    elif args.action == "verify":
        verify_image_signature(args.image, args.key)
    elif args.action == "ecr-audit":
        audit_ecr_repository(args.repo, args.region)
    elif args.action == "ecr-findings":
        get_ecr_scan_findings(args.repo, args.tag, args.region)
    elif args.action == "full-audit":
        full_audit(args.image, args.repo, args.region, args.output)


if __name__ == "__main__":
    main()

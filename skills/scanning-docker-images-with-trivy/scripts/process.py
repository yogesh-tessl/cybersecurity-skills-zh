#!/usr/bin/env python3
"""
Trivy Docker 镜像扫描器 - 自动化扫描与报告工具。

使用 Trivy 扫描 Docker 镜像，解析结果，执行严重性门控，
并生成可操作的报告。
"""

import subprocess
import json
import sys
import os
import argparse
from datetime import datetime
from dataclasses import dataclass, field


@dataclass
class ScanPolicy:
    fail_on_critical: bool = True
    fail_on_high: bool = True
    fail_on_medium: bool = False
    max_critical: int = 0
    max_high: int = 5
    max_medium: int = 20
    ignore_unfixed: bool = False
    scanners: list = field(default_factory=lambda: ["vuln", "secret"])


@dataclass
class VulnSummary:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0
    total: int = 0


def check_trivy_installed() -> bool:
    """验证 Trivy 是否已安装。"""
    try:
        result = subprocess.run(
            ["trivy", "version"], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            version_line = result.stdout.strip().split("\n")[0]
            print(f"[*] {version_line}")
            return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    print("[!] Trivy 未安装。请从 https://trivy.dev 安装")
    return False


def update_db():
    """更新 Trivy 漏洞数据库。"""
    print("[*] 正在更新漏洞数据库...")
    result = subprocess.run(
        ["trivy", "image", "--download-db-only"],
        capture_output=True, text=True, timeout=300
    )
    if result.returncode == 0:
        print("[+] 数据库更新成功")
    else:
        print(f"[!] 数据库更新警告: {result.stderr}")


def scan_image(image: str, policy: ScanPolicy) -> dict:
    """使用 Trivy 扫描 Docker 镜像并返回 JSON 结果。"""
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--scanners", ",".join(policy.scanners),
    ]

    if policy.ignore_unfixed:
        cmd.append("--ignore-unfixed")

    cmd.append(image)

    print(f"[*] 正在扫描镜像: {image}")
    print(f"[*] 扫描器: {', '.join(policy.scanners)}")

    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=600
    )

    if result.returncode != 0 and not result.stdout:
        print(f"[!] 扫描失败: {result.stderr}")
        return {}

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] 解析 Trivy JSON 输出失败")
        return {}


def parse_results(scan_data: dict) -> tuple:
    """将 Trivy JSON 结果解析为漏洞摘要和详情。"""
    summary = VulnSummary()
    vulnerabilities = []
    secrets = []
    misconfigs = []

    results = scan_data.get("Results", [])

    for result in results:
        target = result.get("Target", "unknown")
        result_class = result.get("Class", "")
        result_type = result.get("Type", "")

        # 解析漏洞
        for vuln in result.get("Vulnerabilities", []):
            severity = vuln.get("Severity", "UNKNOWN").upper()

            if severity == "CRITICAL":
                summary.critical += 1
            elif severity == "HIGH":
                summary.high += 1
            elif severity == "MEDIUM":
                summary.medium += 1
            elif severity == "LOW":
                summary.low += 1
            else:
                summary.unknown += 1

            summary.total += 1

            vulnerabilities.append({
                "target": target,
                "type": result_type,
                "vuln_id": vuln.get("VulnerabilityID", ""),
                "pkg_name": vuln.get("PkgName", ""),
                "installed_version": vuln.get("InstalledVersion", ""),
                "fixed_version": vuln.get("FixedVersion", ""),
                "severity": severity,
                "title": vuln.get("Title", ""),
                "description": vuln.get("Description", "")[:200],
                "cvss_score": vuln.get("CVSS", {}).get("nvd", {}).get("V3Score", 0),
                "references": vuln.get("References", [])[:3],
            })

        # 解析机密信息
        for secret in result.get("Secrets", []):
            secrets.append({
                "target": target,
                "rule_id": secret.get("RuleID", ""),
                "category": secret.get("Category", ""),
                "severity": secret.get("Severity", ""),
                "title": secret.get("Title", ""),
                "match": secret.get("Match", "")[:50] + "...",
            })

        # 解析错误配置
        for misconfig in result.get("Misconfigurations", []):
            misconfigs.append({
                "target": target,
                "type": misconfig.get("Type", ""),
                "id": misconfig.get("ID", ""),
                "title": misconfig.get("Title", ""),
                "severity": misconfig.get("Severity", ""),
                "message": misconfig.get("Message", ""),
                "resolution": misconfig.get("Resolution", ""),
            })

    return summary, vulnerabilities, secrets, misconfigs


def evaluate_policy(summary: VulnSummary, policy: ScanPolicy) -> tuple:
    """评估扫描结果是否符合策略。返回 (passed, reasons)。"""
    passed = True
    reasons = []

    if policy.fail_on_critical and summary.critical > policy.max_critical:
        passed = False
        reasons.append(
            f"严重漏洞数 ({summary.critical}) 超过阈值 ({policy.max_critical})"
        )

    if policy.fail_on_high and summary.high > policy.max_high:
        passed = False
        reasons.append(
            f"高危漏洞数 ({summary.high}) 超过阈值 ({policy.max_high})"
        )

    if policy.fail_on_medium and summary.medium > policy.max_medium:
        passed = False
        reasons.append(
            f"中危漏洞数 ({summary.medium}) 超过阈值 ({policy.max_medium})"
        )

    return passed, reasons


def generate_report(image: str, summary: VulnSummary, vulnerabilities: list,
                    secrets: list, misconfigs: list, policy_passed: bool,
                    policy_reasons: list) -> dict:
    """生成综合扫描报告。"""
    return {
        "scan_metadata": {
            "tool": "Trivy",
            "image": image,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "policy_result": "通过（PASS）" if policy_passed else "失败（FAIL）",
        },
        "summary": {
            "total_vulnerabilities": summary.total,
            "critical": summary.critical,
            "high": summary.high,
            "medium": summary.medium,
            "low": summary.low,
            "unknown": summary.unknown,
            "secrets_found": len(secrets),
            "misconfigurations_found": len(misconfigs),
        },
        "policy_evaluation": {
            "passed": policy_passed,
            "failure_reasons": policy_reasons,
        },
        "critical_vulnerabilities": [
            v for v in vulnerabilities if v["severity"] == "CRITICAL"
        ],
        "high_vulnerabilities": [
            v for v in vulnerabilities if v["severity"] == "HIGH"
        ],
        "secrets": secrets,
        "misconfigurations": misconfigs,
        "all_vulnerabilities": vulnerabilities,
    }


def print_report(report: dict):
    """打印人类可读的扫描报告。"""
    meta = report["scan_metadata"]
    summary = report["summary"]

    print("\n" + "=" * 70)
    print("TRIVY 镜像扫描报告（TRIVY IMAGE SCAN REPORT）")
    print("=" * 70)
    print(f"镜像:      {meta['image']}")
    print(f"时间戳:    {meta['timestamp']}")
    print(f"策略:      {meta['policy_result']}")
    print("=" * 70)

    print(f"\n漏洞摘要:")
    print(f"  严重（CRITICAL）:  {summary['critical']}")
    print(f"  高危（HIGH）:      {summary['high']}")
    print(f"  中危（MEDIUM）:    {summary['medium']}")
    print(f"  低危（LOW）:       {summary['low']}")
    print(f"  未知（UNKNOWN）:   {summary['unknown']}")
    print(f"  总计（TOTAL）:     {summary['total_vulnerabilities']}")

    if summary["secrets_found"] > 0:
        print(f"\n  发现机密信息: {summary['secrets_found']}")

    if summary["misconfigurations_found"] > 0:
        print(f"  发现错误配置: {summary['misconfigurations_found']}")

    # 打印严重/高危详情
    for severity in ["critical", "high"]:
        vulns = report.get(f"{severity}_vulnerabilities", [])
        if vulns:
            print(f"\n{severity.upper()} 漏洞:")
            print("-" * 70)
            for v in vulns:
                fixed = v.get("fixed_version", "无修复版本")
                print(f"  {v['vuln_id']} | {v['pkg_name']} {v['installed_version']} -> {fixed}")
                if v.get("title"):
                    print(f"    {v['title']}")

    # 打印策略结果
    policy = report["policy_evaluation"]
    if not policy["passed"]:
        print(f"\n策略失败原因:")
        for reason in policy["failure_reasons"]:
            print(f"  - {reason}")

    print()


def main():
    parser = argparse.ArgumentParser(description="Trivy Docker 镜像扫描器")
    parser.add_argument("image", help="待扫描的 Docker 镜像（如 nginx:latest）")
    parser.add_argument("--output", "-o", default="trivy_report.json", help="输出 JSON 文件")
    parser.add_argument("--max-critical", type=int, default=0, help="最大允许严重漏洞数")
    parser.add_argument("--max-high", type=int, default=5, help="最大允许高危漏洞数")
    parser.add_argument("--ignore-unfixed", action="store_true", help="忽略无修复版本的漏洞")
    parser.add_argument("--scanners", default="vuln,secret",
                        help="逗号分隔的扫描器列表: vuln,misconfig,secret,license")
    parser.add_argument("--update-db", action="store_true", help="扫描前更新数据库")
    args = parser.parse_args()

    if not check_trivy_installed():
        sys.exit(1)

    if args.update_db:
        update_db()

    policy = ScanPolicy(
        max_critical=args.max_critical,
        max_high=args.max_high,
        ignore_unfixed=args.ignore_unfixed,
        scanners=args.scanners.split(","),
    )

    scan_data = scan_image(args.image, policy)
    if not scan_data:
        sys.exit(1)

    summary, vulnerabilities, secrets, misconfigs = parse_results(scan_data)
    policy_passed, policy_reasons = evaluate_policy(summary, policy)

    report = generate_report(
        args.image, summary, vulnerabilities, secrets, misconfigs,
        policy_passed, policy_reasons
    )

    print_report(report)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[*] 完整报告已保存至 {args.output}")

    if not policy_passed:
        print("[!] 策略检查失败 - 镜像不应部署")
        sys.exit(1)

    print("[+] 策略检查通过 - 镜像已批准部署")


if __name__ == "__main__":
    main()

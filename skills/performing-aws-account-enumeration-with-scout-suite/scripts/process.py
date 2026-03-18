#!/usr/bin/env python3
"""
ScoutSuite AWS 安全评估自动化脚本

自动化执行 ScoutSuite 扫描、解析结果，并生成
AWS 安全态势评估的摘要报告。
"""

import json
import subprocess
import sys
import os
from datetime import datetime
from pathlib import Path
from collections import defaultdict


def run_scoutsuite_scan(
    services=None,
    regions=None,
    profile=None,
    report_dir=None
):
    """对 AWS 账户执行 ScoutSuite 扫描。"""
    cmd = ["scout", "aws", "--no-browser"]

    if services:
        cmd.extend(["--services"] + services)
    if regions:
        cmd.extend(["--regions"] + regions)
    if profile:
        cmd.extend(["--profile", profile])
    if report_dir:
        cmd.extend(["--report-dir", report_dir])

    print(f"[*] 正在运行 ScoutSuite 扫描: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(f"[!] ScoutSuite 扫描失败: {result.stderr}")
        return False

    print("[+] ScoutSuite 扫描成功完成")
    return True


def parse_scoutsuite_results(report_dir):
    """解析 ScoutSuite JSON 结果并提取发现项。"""
    results_file = Path(report_dir) / "scoutsuite-results" / "scoutsuite_results.json"

    if not results_file.exists():
        # 尝试备用路径结构
        for path in Path(report_dir).rglob("scoutsuite_results*.json"):
            results_file = path
            break

    if not results_file.exists():
        print(f"[!] 在 {report_dir} 中未找到结果文件")
        return None

    with open(results_file, "r") as f:
        return json.load(f)


def extract_findings(results):
    """从 ScoutSuite 结果中提取并分类发现项。"""
    findings_summary = {
        "danger": [],
        "warning": [],
        "good": []
    }
    service_summary = defaultdict(lambda: {"danger": 0, "warning": 0, "good": 0})

    services = results.get("services", {})
    for service_name, service_data in services.items():
        findings = service_data.get("findings", {})
        for finding_id, finding in findings.items():
            level = finding.get("level", "warning")
            flagged = finding.get("flagged_items", 0)
            total = finding.get("checked_items", 0)
            description = finding.get("description", "No description")
            rationale = finding.get("rationale", "")

            entry = {
                "id": finding_id,
                "service": service_name,
                "description": description,
                "rationale": rationale,
                "flagged_items": flagged,
                "checked_items": total,
                "level": level
            }

            if flagged > 0:
                if level == "danger":
                    findings_summary["danger"].append(entry)
                    service_summary[service_name]["danger"] += flagged
                elif level == "warning":
                    findings_summary["warning"].append(entry)
                    service_summary[service_name]["warning"] += flagged
            else:
                findings_summary["good"].append(entry)
                service_summary[service_name]["good"] += 1

    return findings_summary, dict(service_summary)


def generate_report(findings_summary, service_summary, output_file=None):
    """生成基于文本的摘要报告。"""
    report_lines = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report_lines.append("=" * 70)
    report_lines.append("ScoutSuite AWS 安全评估报告")
    report_lines.append(f"生成时间: {timestamp}")
    report_lines.append("=" * 70)

    # 执行摘要
    danger_count = len(findings_summary["danger"])
    warning_count = len(findings_summary["warning"])
    good_count = len(findings_summary["good"])

    report_lines.append(f"\n## 执行摘要")
    report_lines.append(f"  严重发现项 : {danger_count}")
    report_lines.append(f"  警告发现项  : {warning_count}")
    report_lines.append(f"  通过检查项  : {good_count}")

    # 服务分类
    report_lines.append(f"\n## 服务分类")
    report_lines.append(f"{'Service':<20} {'Danger':<10} {'Warning':<10} {'Good':<10}")
    report_lines.append("-" * 50)
    for service, counts in sorted(service_summary.items()):
        report_lines.append(
            f"{service:<20} {counts['danger']:<10} {counts['warning']:<10} {counts['good']:<10}"
        )

    # 严重发现项详情
    if findings_summary["danger"]:
        report_lines.append(f"\n## 严重发现项（需立即处理）")
        report_lines.append("-" * 50)
        for finding in sorted(findings_summary["danger"], key=lambda x: x["flagged_items"], reverse=True):
            report_lines.append(f"\n  [{finding['service'].upper()}] {finding['id']}")
            report_lines.append(f"  描述: {finding['description']}")
            report_lines.append(f"  标记项: {finding['flagged_items']}/{finding['checked_items']}")
            if finding["rationale"]:
                report_lines.append(f"  理由: {finding['rationale']}")

    # 警告发现项
    if findings_summary["warning"]:
        report_lines.append(f"\n## 警告发现项")
        report_lines.append("-" * 50)
        for finding in sorted(findings_summary["warning"], key=lambda x: x["flagged_items"], reverse=True)[:20]:
            report_lines.append(f"\n  [{finding['service'].upper()}] {finding['id']}")
            report_lines.append(f"  描述: {finding['description']}")
            report_lines.append(f"  标记项: {finding['flagged_items']}/{finding['checked_items']}")

    report = "\n".join(report_lines)

    if output_file:
        with open(output_file, "w") as f:
            f.write(report)
        print(f"[+] 报告已保存至 {output_file}")
    else:
        print(report)

    return report


def check_compliance_gate(findings_summary, max_danger=0, max_warning=10):
    """检查发现项是否满足 CI/CD 合规门禁阈值。"""
    danger_count = len(findings_summary["danger"])
    warning_count = len(findings_summary["warning"])

    passed = True

    if danger_count > max_danger:
        print(f"[FAIL] {danger_count} 个严重发现项超出阈值 {max_danger}")
        passed = False
    else:
        print(f"[PASS] 严重发现项 ({danger_count}) 在阈值 ({max_danger}) 以内")

    if warning_count > max_warning:
        print(f"[WARN] {warning_count} 个警告发现项超出阈值 {max_warning}")

    return passed


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="ScoutSuite AWS 安全评估")
    parser.add_argument("--scan", action="store_true", help="运行 ScoutSuite 扫描")
    parser.add_argument("--parse", type=str, help="解析已有的 ScoutSuite 结果目录")
    parser.add_argument("--services", nargs="+", default=None, help="要扫描的 AWS 服务")
    parser.add_argument("--regions", nargs="+", default=None, help="要扫描的 AWS 区域")
    parser.add_argument("--profile", type=str, default=None, help="AWS 配置文件名称")
    parser.add_argument("--report-dir", type=str, default="./scoutsuite-report", help="报告输出目录")
    parser.add_argument("--output", type=str, default=None, help="摘要报告的输出文件")
    parser.add_argument("--gate", action="store_true", help="运行合规门禁检查")
    parser.add_argument("--max-danger", type=int, default=0, help="允许的最大严重发现项数")

    args = parser.parse_args()

    if args.scan:
        success = run_scoutsuite_scan(
            services=args.services,
            regions=args.regions,
            profile=args.profile,
            report_dir=args.report_dir
        )
        if not success:
            sys.exit(1)

    report_dir = args.parse or args.report_dir
    results = parse_scoutsuite_results(report_dir)

    if results:
        findings_summary, service_summary = extract_findings(results)
        generate_report(findings_summary, service_summary, args.output)

        if args.gate:
            passed = check_compliance_gate(findings_summary, max_danger=args.max_danger)
            sys.exit(0 if passed else 1)

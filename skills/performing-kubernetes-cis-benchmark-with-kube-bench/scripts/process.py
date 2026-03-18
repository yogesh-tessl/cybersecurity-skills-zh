#!/usr/bin/env python3
"""
kube-bench CIS 基准报告器 - 解析 kube-bench JSON 输出，
生成合规报告并跟踪趋势变化。
"""

import json
import sys
import argparse
from pathlib import Path
from datetime import datetime
from collections import Counter


def parse_kube_bench_json(filepath: str) -> dict:
    """解析 kube-bench JSON 输出文件。"""
    path = Path(filepath)
    if not path.exists():
        print(f"文件不存在: {filepath}", file=sys.stderr)
        sys.exit(1)
    return json.loads(path.read_text())


def extract_checks(data: dict) -> list:
    """从 kube-bench 结果中提取所有单项检查。"""
    checks = []
    for control in data.get("Controls", []):
        section = control.get("id", "")
        section_text = control.get("text", "")
        for group in control.get("tests", []):
            group_id = group.get("section", "")
            for result in group.get("results", []):
                checks.append({
                    "section": section,
                    "section_text": section_text,
                    "group": group_id,
                    "id": result.get("test_number", ""),
                    "description": result.get("test_desc", ""),
                    "status": result.get("status", ""),
                    "scored": result.get("scored", False),
                    "remediation": result.get("remediation", ""),
                    "reason": result.get("reason", ""),
                })
    return checks


def generate_summary(checks: list) -> dict:
    """生成统计摘要。"""
    status_counts = Counter(c["status"] for c in checks)
    section_counts = {}
    for c in checks:
        sec = c["section"]
        if sec not in section_counts:
            section_counts[sec] = {"section_text": c["section_text"], "PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
        status = c["status"]
        if status in section_counts[sec]:
            section_counts[sec][status] += 1

    total = len(checks)
    passed = status_counts.get("PASS", 0)
    score = (passed / total * 100) if total > 0 else 0

    return {
        "total_checks": total,
        "pass": status_counts.get("PASS", 0),
        "fail": status_counts.get("FAIL", 0),
        "warn": status_counts.get("WARN", 0),
        "info": status_counts.get("INFO", 0),
        "score_percent": round(score, 1),
        "by_section": section_counts,
    }


def generate_report(data: dict, output_path: str = None) -> str:
    """生成 Markdown 格式的 CIS 基准报告。"""
    checks = extract_checks(data)
    summary = generate_summary(checks)
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    report = f"""# CIS Kubernetes 基准报告

**日期:** {timestamp}
**检查总数:** {summary['total_checks']}
**得分:** {summary['score_percent']}%

## 摘要

| 状态 | 数量 |
|--------|-------|
| PASS | {summary['pass']} |
| FAIL | {summary['fail']} |
| WARN | {summary['warn']} |
| INFO | {summary['info']} |

## 各节结果

| 节 | 描述 | 通过 | 失败 | 警告 |
|---------|-------------|------|------|------|
"""
    for sec_id, sec in sorted(summary["by_section"].items()):
        report += f"| {sec_id} | {sec['section_text']} | {sec['PASS']} | {sec['FAIL']} | {sec['WARN']} |\n"

    failed = [c for c in checks if c["status"] == "FAIL"]
    if failed:
        report += "\n## 失败检查项（需要修复）\n\n"
        for c in failed:
            report += f"### {c['id']} - {c['description']}\n"
            report += f"- **状态:** FAIL\n"
            report += f"- **计分项:** {c['scored']}\n"
            if c['remediation']:
                report += f"- **修复建议:** {c['remediation']}\n"
            report += "\n"

    if output_path:
        Path(output_path).write_text(report)
        print(f"报告已写入 {output_path}")

    return report


def compare_scans(current_file: str, previous_file: str):
    """比较两次 kube-bench 扫描结果。"""
    current = extract_checks(parse_kube_bench_json(current_file))
    previous = extract_checks(parse_kube_bench_json(previous_file))

    curr_summary = generate_summary(current)
    prev_summary = generate_summary(previous)

    print("\n=== CIS 基准对比 ===\n")
    print(f"{'指标':<20} {'上次':<12} {'当前':<12} {'变化'}")
    print("-" * 55)

    for metric in ["pass", "fail", "warn"]:
        prev_val = prev_summary[metric]
        curr_val = curr_summary[metric]
        change = curr_val - prev_val
        sign = "+" if change > 0 else ""
        print(f"{metric.upper():<20} {prev_val:<12} {curr_val:<12} {sign}{change}")

    print(f"{'得分':<20} {prev_summary['score_percent']}%{'':<7} {curr_summary['score_percent']}%")


def main():
    parser = argparse.ArgumentParser(description="kube-bench CIS 基准报告器")
    subparsers = parser.add_subparsers(dest="command")

    report_cmd = subparsers.add_parser("report", help="从 kube-bench JSON 生成报告")
    report_cmd.add_argument("input", help="kube-bench JSON 输出文件")
    report_cmd.add_argument("--output", "-o", help="输出 Markdown 报告路径")

    compare_cmd = subparsers.add_parser("compare", help="比较两次扫描结果")
    compare_cmd.add_argument("current", help="当前扫描 JSON")
    compare_cmd.add_argument("previous", help="上次扫描 JSON")

    summary_cmd = subparsers.add_parser("summary", help="从 JSON 打印摘要")
    summary_cmd.add_argument("input", help="kube-bench JSON 输出文件")

    args = parser.parse_args()

    if args.command == "report":
        data = parse_kube_bench_json(args.input)
        report = generate_report(data, args.output)
        if not args.output:
            print(report)

    elif args.command == "compare":
        compare_scans(args.current, args.previous)

    elif args.command == "summary":
        data = parse_kube_bench_json(args.input)
        checks = extract_checks(data)
        summary = generate_summary(checks)
        print(json.dumps(summary, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()

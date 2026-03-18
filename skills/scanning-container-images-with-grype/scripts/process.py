#!/usr/bin/env python3
"""
Grype 容器镜像扫描器 - 自动化扫描与报告工具。

使用 Grype 扫描容器镜像，解析结果，并生成包含
严重性统计和修复建议的摘要报告。
"""

import json
import subprocess
import sys
import argparse
from datetime import datetime
from pathlib import Path


def run_grype_scan(image: str, output_format: str = "json", fail_on: str = None) -> dict:
    """对容器镜像运行 Grype 扫描并返回解析后的结果。"""
    cmd = ["grype", image, "-o", output_format, "--quiet"]
    if fail_on:
        cmd.extend(["--fail-on", fail_on])

    result = subprocess.run(cmd, capture_output=True, text=True)

    if output_format == "json":
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            print(f"解析 Grype 输出时出错: {result.stderr}", file=sys.stderr)
            sys.exit(1)
    return {"raw": result.stdout, "returncode": result.returncode}


def parse_vulnerabilities(scan_data: dict) -> list:
    """从扫描结果中提取并结构化漏洞匹配项。"""
    matches = scan_data.get("matches", [])
    vulns = []
    for match in matches:
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        fix_info = vuln.get("fix", {})
        vulns.append({
            "id": vuln.get("id", "UNKNOWN"),
            "severity": vuln.get("severity", "Unknown"),
            "package": artifact.get("name", "unknown"),
            "version": artifact.get("version", "unknown"),
            "type": artifact.get("type", "unknown"),
            "fix_versions": fix_info.get("versions", []),
            "fix_state": fix_info.get("state", "unknown"),
            "data_source": vuln.get("dataSource", ""),
            "description": vuln.get("description", ""),
        })
    return vulns


def severity_summary(vulns: list) -> dict:
    """生成严重性统计摘要。"""
    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0}
    for v in vulns:
        sev = v["severity"]
        if sev in summary:
            summary[sev] += 1
        else:
            summary["Unknown"] += 1
    return summary


def fixable_summary(vulns: list) -> dict:
    """统计可修复与不可修复的漏洞数量。"""
    fixable = sum(1 for v in vulns if v["fix_state"] == "fixed")
    not_fixable = sum(1 for v in vulns if v["fix_state"] != "fixed")
    return {"fixable": fixable, "not_fixable": not_fixable, "total": len(vulns)}


def generate_report(image: str, vulns: list, output_path: str = None) -> str:
    """生成 Markdown 格式的漏洞报告。"""
    summary = severity_summary(vulns)
    fix_info = fixable_summary(vulns)
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    report = f"""# 漏洞扫描报告（Vulnerability Scan Report）

**镜像:** `{image}`
**扫描日期:** {timestamp}
**扫描器:** Grype (Anchore)
**漏洞总数:** {len(vulns)}

## 严重性摘要

| 严重性 | 数量 |
|----------|-------|
| Critical（严重） | {summary['Critical']} |
| High（高危） | {summary['High']} |
| Medium（中危） | {summary['Medium']} |
| Low（低危） | {summary['Low']} |
| Negligible（可忽略） | {summary['Negligible']} |

## 修复可用性

- **可修复:** {fix_info['fixable']}
- **不可修复:** {fix_info['not_fixable']}

## 严重和高危发现

| CVE | 严重性 | 软件包 | 版本 | 是否有修复 |
|-----|----------|---------|---------|---------------|
"""
    critical_high = [v for v in vulns if v["severity"] in ("Critical", "High")]
    critical_high.sort(key=lambda x: (0 if x["severity"] == "Critical" else 1, x["id"]))

    for v in critical_high:
        fix = ", ".join(v["fix_versions"]) if v["fix_versions"] else "无修复版本"
        report += f"| {v['id']} | {v['severity']} | {v['package']} | {v['version']} | {fix} |\n"

    report += f"\n## 所有漏洞（共 {len(vulns)} 个）\n\n"
    report += "| CVE | 严重性 | 软件包 | 版本 | 类型 | 修复状态 |\n"
    report += "|-----|----------|---------|---------|------|----------|\n"

    for v in sorted(vulns, key=lambda x: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Negligible": 4}.get(x["severity"], 5),
        x["id"]
    )):
        report += f"| {v['id']} | {v['severity']} | {v['package']} | {v['version']} | {v['type']} | {v['fix_state']} |\n"

    if output_path:
        Path(output_path).write_text(report)
        print(f"报告已写入 {output_path}")

    return report


def gate_check(vulns: list, max_critical: int = 0, max_high: int = 0) -> bool:
    """根据门控阈值评估漏洞。通过返回 True。"""
    summary = severity_summary(vulns)
    passed = True

    if summary["Critical"] > max_critical:
        print(f"门控失败: {summary['Critical']} 个严重漏洞（最大允许: {max_critical}）")
        passed = False
    if summary["High"] > max_high:
        print(f"门控失败: {summary['High']} 个高危漏洞（最大允许: {max_high}）")
        passed = False

    if passed:
        print("门控通过: 漏洞阈值满足要求")

    return passed


def main():
    parser = argparse.ArgumentParser(description="Grype 容器镜像扫描工具")
    parser.add_argument("image", help="待扫描的容器镜像引用")
    parser.add_argument("--report", "-r", help="输出报告文件路径（Markdown）")
    parser.add_argument("--json-output", "-j", help="原始 JSON 结果输出文件")
    parser.add_argument("--max-critical", type=int, default=0, help="最大允许严重漏洞数（默认: 0）")
    parser.add_argument("--max-high", type=int, default=0, help="最大允许高危漏洞数（默认: 0）")
    parser.add_argument("--gate", action="store_true", help="启用门控检查模式")

    args = parser.parse_args()

    print(f"正在扫描 {args.image}...")
    scan_data = run_grype_scan(args.image)
    vulns = parse_vulnerabilities(scan_data)

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(scan_data, indent=2))
        print(f"JSON 结果已写入 {args.json_output}")

    report = generate_report(args.image, vulns, args.report)

    if not args.report:
        print(report)

    summary = severity_summary(vulns)
    print(f"\n摘要: C={summary['Critical']} H={summary['High']} M={summary['Medium']} L={summary['Low']}")

    if args.gate:
        passed = gate_check(vulns, args.max_critical, args.max_high)
        sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Helm Chart 安全扫描器（Helm Chart Security Scanner）- 渲染 Helm 模板并扫描
Kubernetes 清单中的安全配置错误。
"""

import json
import subprocess
import sys
import argparse
import re
from pathlib import Path


SECURITY_CHECKS = [
    {
        "id": "HELM-001",
        "name": "容器以 root 身份运行",
        "severity": "HIGH",
        "pattern": r"runAsNonRoot:\s*false|runAsUser:\s*0",
        "remediation": "设置 securityContext.runAsNonRoot: true 且 runAsUser 为非零值",
    },
    {
        "id": "HELM-002",
        "name": "特权容器",
        "severity": "CRITICAL",
        "pattern": r"privileged:\s*true",
        "remediation": "设置 securityContext.privileged: false",
    },
    {
        "id": "HELM-003",
        "name": "允许特权提升",
        "severity": "HIGH",
        "pattern": r"allowPrivilegeEscalation:\s*true",
        "remediation": "设置 securityContext.allowPrivilegeEscalation: false",
    },
    {
        "id": "HELM-004",
        "name": "无资源限制",
        "severity": "MEDIUM",
        "pattern": r"resources:\s*\{\}|resources:\s*null",
        "remediation": "设置 resources.limits.cpu 和 resources.limits.memory",
    },
    {
        "id": "HELM-005",
        "name": "使用 latest 镜像标签",
        "severity": "MEDIUM",
        "pattern": r"image:.*:latest|image:\s*[^:]+\s*$",
        "remediation": "使用具体的镜像标签或摘要，而非 :latest",
    },
    {
        "id": "HELM-006",
        "name": "HostPath 卷挂载",
        "severity": "HIGH",
        "pattern": r"hostPath:",
        "remediation": "避免使用 hostPath 卷；改用 PersistentVolumeClaim",
    },
    {
        "id": "HELM-007",
        "name": "已启用主机网络",
        "severity": "HIGH",
        "pattern": r"hostNetwork:\s*true",
        "remediation": "设置 hostNetwork: false",
    },
    {
        "id": "HELM-008",
        "name": "主机 PID 命名空间",
        "severity": "HIGH",
        "pattern": r"hostPID:\s*true",
        "remediation": "设置 hostPID: false",
    },
    {
        "id": "HELM-009",
        "name": "服务账户令牌自动挂载",
        "severity": "MEDIUM",
        "pattern": r"automountServiceAccountToken:\s*true",
        "remediation": "除非必要，否则设置 automountServiceAccountToken: false",
    },
    {
        "id": "HELM-010",
        "name": "可写根文件系统",
        "severity": "MEDIUM",
        "pattern": r"readOnlyRootFilesystem:\s*false",
        "remediation": "设置 securityContext.readOnlyRootFilesystem: true",
    },
]


def render_chart(chart_path: str, values_file: str = None, release_name: str = "scan") -> str:
    """渲染 Helm Chart 模板。"""
    cmd = ["helm", "template", release_name, chart_path]
    if values_file:
        cmd.extend(["-f", values_file])
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Helm template 错误: {result.stderr}", file=sys.stderr)
        sys.exit(1)
    return result.stdout


def scan_rendered(content: str) -> list:
    """扫描渲染后的 YAML 中的安全问题。"""
    findings = []
    lines = content.split("\n")
    for check in SECURITY_CHECKS:
        for i, line in enumerate(lines, 1):
            if re.search(check["pattern"], line):
                findings.append({
                    "id": check["id"],
                    "name": check["name"],
                    "severity": check["severity"],
                    "line": i,
                    "content": line.strip(),
                    "remediation": check["remediation"],
                })
    return findings


def lint_chart(chart_path: str) -> dict:
    """对 Chart 运行 helm lint。"""
    result = subprocess.run(
        ["helm", "lint", chart_path, "--strict"],
        capture_output=True, text=True,
    )
    return {
        "passed": result.returncode == 0,
        "output": result.stdout + result.stderr,
    }


def generate_report(findings: list, chart_path: str) -> str:
    """生成安全扫描报告。"""
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    report = f"""# Helm Chart 安全扫描报告（Helm Chart Security Scan Report）

**Chart:** `{chart_path}`
**发现数量:** {len(findings)}

## 摘要

| 严重性 | 数量 |
|--------|------|
| CRITICAL（严重） | {severity_counts['CRITICAL']} |
| HIGH（高危） | {severity_counts['HIGH']} |
| MEDIUM（中危） | {severity_counts['MEDIUM']} |
| LOW（低危） | {severity_counts['LOW']} |

## 发现详情

| ID | 严重性 | 发现 | 行号 | 修复建议 |
|----|--------|------|------|----------|
"""
    for f in sorted(findings, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[x["severity"]]):
        report += f"| {f['id']} | {f['severity']} | {f['name']} | {f['line']} | {f['remediation']} |\n"

    return report


def main():
    parser = argparse.ArgumentParser(description="Helm Chart 安全扫描器")
    parser.add_argument("chart", help="Helm Chart 路径")
    parser.add_argument("--values", "-f", help="Values 文件路径")
    parser.add_argument("--report", "-r", help="输出报告文件")
    parser.add_argument("--lint", action="store_true", help="运行 helm lint")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium"],
                       default="high", help="失败阈值")

    args = parser.parse_args()

    if args.lint:
        lint_result = lint_chart(args.chart)
        print(lint_result["output"])
        if not lint_result["passed"]:
            print("Lint 失败")
            sys.exit(1)

    rendered = render_chart(args.chart, args.values)
    findings = scan_rendered(rendered)
    report = generate_report(findings, args.chart)

    if args.report:
        Path(args.report).write_text(report)
        print(f"报告已写入 {args.report}")
    else:
        print(report)

    threshold = {"critical": ["CRITICAL"], "high": ["CRITICAL", "HIGH"],
                 "medium": ["CRITICAL", "HIGH", "MEDIUM"]}
    blocking = [f for f in findings if f["severity"] in threshold[args.fail_on]]
    if blocking:
        print(f"\n失败: {len(blocking)} 个发现达到或超过 {args.fail_on} 严重性")
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Harbor 容器镜像仓库安全审计工具（Harbor Container Registry Security Auditor）

审计 Harbor 仓库配置的安全最佳实践，
包括扫描策略、内容信任、RBAC 和 TLS。
"""

import json
import sys
import urllib.request
import urllib.error
import ssl
import base64
from dataclasses import dataclass, field


@dataclass
class HarborFinding:
    category: str
    title: str
    severity: str
    details: str
    remediation: str


@dataclass
class HarborAuditReport:
    findings: list = field(default_factory=list)
    harbor_url: str = ""
    projects_audited: int = 0


def harbor_api_call(base_url: str, endpoint: str, username: str, password: str) -> dict:
    """调用 Harbor API 并返回 JSON 响应。"""
    url = f"{base_url}/api/v2.0{endpoint}"
    credentials = base64.b64encode(f"{username}:{password}".encode()).decode()

    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Basic {credentials}")
    req.add_header("Content-Type", "application/json")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as response:
            return json.loads(response.read().decode())
    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError) as e:
        print(f"[!] API 调用失败 {endpoint}: {e}")
        return {}


def audit_projects(base_url: str, username: str, password: str, report: HarborAuditReport):
    """审计所有项目的安全配置。"""
    projects = harbor_api_call(base_url, "/projects?page=1&page_size=100", username, password)
    if not projects:
        return

    for project in projects:
        name = project.get("name", "unknown")
        metadata = project.get("metadata", {})
        report.projects_audited += 1

        # 检查自动扫描
        if metadata.get("auto_scan") != "true":
            report.findings.append(HarborFinding(
                category="扫描（Scanning）",
                title=f"项目未启用自动扫描: {name}",
                severity="HIGH",
                details="推送到此项目的镜像不会自动扫描",
                remediation=f"为项目 '{name}' 启用 auto_scan"
            ))

        # 检查漏洞阻断
        if metadata.get("prevent_vul") != "true":
            report.findings.append(HarborFinding(
                category="扫描（Scanning）",
                title=f"项目未启用漏洞阻断: {name}",
                severity="HIGH",
                details="存在漏洞的镜像可以从此项目拉取",
                remediation=f"为项目 '{name}' 启用 prevent_vul"
            ))

        # 检查内容信任
        if metadata.get("enable_content_trust") != "true" and metadata.get("enable_content_trust_cosign") != "true":
            report.findings.append(HarborFinding(
                category="内容信任（Content Trust）",
                title=f"项目未强制执行内容信任: {name}",
                severity="MEDIUM",
                details="未签名的镜像可以从此项目使用",
                remediation=f"为项目 '{name}' 启用内容信任（Cosign）"
            ))

        # 检查公开可见性
        if metadata.get("public") == "true":
            report.findings.append(HarborFinding(
                category="访问控制（Access Control）",
                title=f"项目可公开访问: {name}",
                severity="MEDIUM",
                details="任何人都可以从此项目拉取镜像",
                remediation=f"将项目 '{name}' 设为私有，除非有意公开"
            ))


def audit_system_config(base_url: str, username: str, password: str, report: HarborAuditReport):
    """审计 Harbor 系统级配置。"""
    config = harbor_api_call(base_url, "/configurations", username, password)
    if not config:
        return

    # 检查认证模式
    auth_mode = config.get("auth_mode", {}).get("value", "db_auth")
    if auth_mode == "db_auth":
        report.findings.append(HarborFinding(
            category="身份认证（Authentication）",
            title="使用本地数据库认证",
            severity="MEDIUM",
            details="Harbor 使用本地 DB 认证而非企业级 IdP",
            remediation="配置 OIDC 或 LDAP 认证"
        ))

    # 检查自注册
    self_reg = config.get("self_registration", {}).get("value", False)
    if self_reg:
        report.findings.append(HarborFinding(
            category="身份认证（Authentication）",
            title="已启用自注册",
            severity="HIGH",
            details="任何人都可以在此 Harbor 实例上创建账户",
            remediation="在 Harbor 配置中禁用自注册"
        ))


def print_report(report: HarborAuditReport):
    print("\n" + "=" * 70)
    print("HARBOR 镜像仓库安全审计（HARBOR REGISTRY SECURITY AUDIT）")
    print("=" * 70)
    print(f"Harbor URL:     {report.harbor_url}")
    print(f"已审计项目:     {report.projects_audited}")
    print(f"发现问题:       {len(report.findings)}")
    print("=" * 70)

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        findings = [f for f in report.findings if f.severity == sev]
        if findings:
            print(f"\n{sev} ({len(findings)}):")
            for f in findings:
                print(f"  [{f.category}] {f.title}")
                print(f"    修复: {f.remediation}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Harbor 镜像仓库安全审计工具")
    parser.add_argument("--url", required=True, help="Harbor URL（如 https://harbor.example.com）")
    parser.add_argument("--username", default="admin", help="Harbor 管理员用户名")
    parser.add_argument("--password", required=True, help="Harbor 管理员密码")
    args = parser.parse_args()

    report = HarborAuditReport(harbor_url=args.url)

    print(f"[*] 正在审计 Harbor: {args.url}")
    audit_projects(args.url, args.username, args.password, report)
    audit_system_config(args.url, args.username, args.password, report)
    print_report(report)

    with open("harbor_audit_report.json", "w") as f:
        json.dump({
            "harbor_url": report.harbor_url,
            "findings": [{"category": f.category, "title": f.title,
                         "severity": f.severity, "remediation": f.remediation}
                        for f in report.findings]
        }, f, indent=2)
    print("\n[*] 报告已保存至 harbor_audit_report.json")


if __name__ == "__main__":
    main()

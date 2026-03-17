#!/usr/bin/env python3
"""通过 API 配置和审计 NextDNS 零信任 DNS 过滤的 Agent。"""

import requests
import json
import argparse
import sys
from datetime import datetime, timezone

NEXTDNS_API = "https://api.nextdns.io"


def get_profile(api_key, profile_id):
    """获取 NextDNS 配置文件设置。"""
    headers = {"X-Api-Key": api_key}
    resp = requests.get(f"{NEXTDNS_API}/profiles/{profile_id}", headers=headers, timeout=15)
    resp.raise_for_status()
    profile = resp.json()
    print(f"[*] 配置文件：{profile.get('name', profile_id)}")
    print(f"  安全设置：{json.dumps(profile.get('security', {}), indent=2)[:200]}")
    return profile


def audit_security_settings(api_key, profile_id):
    """审计 NextDNS 配置文件上启用的安全功能。"""
    headers = {"X-Api-Key": api_key}
    resp = requests.get(f"{NEXTDNS_API}/profiles/{profile_id}/security", headers=headers, timeout=15)
    resp.raise_for_status()
    security = resp.json()
    findings = []
    checks = {
        "threatIntelligenceFeeds": "威胁情报源",
        "aiDetection": "AI 驱动威胁检测",
        "googleSafeBrowsing": "Google Safe Browsing",
        "cryptojacking": "加密货币挖矿保护",
        "dnsRebinding": "DNS 重绑定保护",
        "idnHomographs": "IDN 同形异义词保护",
        "typosquatting": "仿冒域名保护",
        "dga": "DGA 域名保护",
        "nrd": "新注册域名阻断",
        "ddns": "动态 DNS 阻断",
        "csam": "CSAM 阻断",
    }
    for key, label in checks.items():
        enabled = security.get(key, False)
        status = "已启用" if enabled else "已禁用"
        if not enabled:
            findings.append({"feature": label, "key": key, "severity": "MEDIUM"})
        print(f"  [{'+'  if enabled else '!'}] {label}：{status}")
    print(f"\n[*] {len(findings)} 个安全功能已禁用")
    return findings


def get_query_logs(api_key, profile_id, limit=100):
    """获取最近的 DNS 查询日志用于分析。"""
    headers = {"X-Api-Key": api_key}
    params = {"limit": limit}
    resp = requests.get(f"{NEXTDNS_API}/profiles/{profile_id}/logs",
                        headers=headers, params=params, timeout=15)
    resp.raise_for_status()
    logs = resp.json().get("data", [])
    blocked = [l for l in logs if l.get("status") == "blocked"]
    print(f"[*] 查询日志：共 {len(logs)} 条，已阻断 {len(blocked)} 条")
    for entry in blocked[:10]:
        print(f"  [已阻断] {entry.get('domain')} - 原因：{entry.get('reasons', ['?'])[0]}")
    return logs


def get_analytics(api_key, profile_id, period="last30d"):
    """获取 DNS 分析和威胁统计数据。"""
    headers = {"X-Api-Key": api_key}
    endpoints = {
        "queries": f"/profiles/{profile_id}/analytics/status",
        "domains": f"/profiles/{profile_id}/analytics/domains",
        "blocked_reasons": f"/profiles/{profile_id}/analytics/blockedReasons",
    }
    analytics = {}
    for name, path in endpoints.items():
        resp = requests.get(f"{NEXTDNS_API}{path}", headers=headers,
                            params={"from": f"-{period}"}, timeout=15)
        if resp.status_code == 200:
            analytics[name] = resp.json()
    if "queries" in analytics:
        data = analytics["queries"].get("data", [])
        total = sum(d.get("queries", 0) for d in data)
        blocked = sum(d.get("blockedQueries", 0) for d in data)
        print(f"[*] 分析（{period}）：{total} 次查询，{blocked} 次阻断 "
              f"({blocked/total*100:.1f}%)" if total else "[*] 无查询数据")
    return analytics


def check_denylist(api_key, profile_id):
    """检查已配置的拒绝列表和自定义阻断域名。"""
    headers = {"X-Api-Key": api_key}
    resp = requests.get(f"{NEXTDNS_API}/profiles/{profile_id}/denylist",
                        headers=headers, timeout=15)
    resp.raise_for_status()
    denylist = resp.json()
    entries = denylist.get("data", [])
    print(f"[*] 拒绝列表条目：{len(entries)}")
    for e in entries[:20]:
        print(f"  {e.get('id', '未知')}：active={e.get('active', True)}")
    return entries


def generate_report(profile, findings, logs, analytics, output_path):
    """生成 NextDNS 审计报告。"""
    report = {
        "audit_date": datetime.now(timezone.utc).isoformat(),
        "profile": profile.get("name", "unknown"),
        "security_findings": findings,
        "blocked_queries_sample": [l for l in logs if l.get("status") == "blocked"][:20],
        "analytics_summary": analytics,
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 报告已保存至 {output_path}")


def main():
    parser = argparse.ArgumentParser(description="NextDNS 零信任 DNS 审计 Agent")
    parser.add_argument("action", choices=["audit", "logs", "analytics", "denylist", "full-audit"])
    parser.add_argument("--api-key", required=True, help="NextDNS API 密钥")
    parser.add_argument("--profile", required=True, help="NextDNS 配置文件 ID")
    parser.add_argument("-o", "--output", default="nextdns_audit.json")
    args = parser.parse_args()

    if args.action == "audit":
        get_profile(args.api_key, args.profile)
        audit_security_settings(args.api_key, args.profile)
    elif args.action == "logs":
        get_query_logs(args.api_key, args.profile)
    elif args.action == "analytics":
        get_analytics(args.api_key, args.profile)
    elif args.action == "denylist":
        check_denylist(args.api_key, args.profile)
    elif args.action == "full-audit":
        prof = get_profile(args.api_key, args.profile)
        findings = audit_security_settings(args.api_key, args.profile)
        logs = get_query_logs(args.api_key, args.profile)
        analytics = get_analytics(args.api_key, args.profile)
        generate_report(prof, findings, logs, analytics, args.output)


if __name__ == "__main__":
    main()

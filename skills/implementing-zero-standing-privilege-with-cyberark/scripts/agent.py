#!/usr/bin/env python3
"""通过 REST API 审计 CyberArk 零常设权限（ZSP）配置的代理。"""

import requests
import json
import argparse
import sys
from datetime import datetime, timezone
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def authenticate(base_url, username, password, auth_method="CyberArk"):
    """向 CyberArk PVWA 进行认证并获取会话令牌。"""
    url = f"{base_url}/api/auth/{auth_method}/Logon"
    payload = {"username": username, "password": password}
    resp = requests.post(url, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    token = resp.json().strip('"')
    print(f"[*] 已以 {username} 身份认证到 CyberArk PVWA")
    return {"Authorization": token}


def list_safes(base_url, headers):
    """列出所有保险箱以审计访问策略。"""
    url = f"{base_url}/api/Safes"
    resp = requests.get(url, headers=headers, verify=False, timeout=30)
    resp.raise_for_status()
    safes = resp.json().get("value", [])
    print(f"[*] 发现 {len(safes)} 个保险箱")
    for s in safes[:20]:
        print(f"  {s['safeName']}（保留期: {s.get('numberOfDaysRetention', 'N/A')} 天）")
    return safes


def audit_safe_members(base_url, headers, safe_name):
    """审计特定保险箱的成员和权限。"""
    url = f"{base_url}/api/Safes/{safe_name}/Members"
    resp = requests.get(url, headers=headers, verify=False, timeout=30)
    resp.raise_for_status()
    members = resp.json().get("value", [])
    findings = []
    for m in members:
        perms = m.get("permissions", {})
        if perms.get("useAccounts") and perms.get("retrieveAccounts"):
            if not m.get("memberType") == "Role":
                findings.append({
                    "safe": safe_name, "member": m.get("memberName"),
                    "issue": "常设的检索+使用权限（非 JIT）",
                    "severity": "HIGH",
                })
                print(f"  [!] {m.get('memberName')} 对 {safe_name} 具有常设访问权限")
    return findings


def list_platforms(base_url, headers):
    """列出平台以验证 JIT/ZSP 配置。"""
    url = f"{base_url}/api/Platforms"
    resp = requests.get(url, headers=headers, verify=False, timeout=30)
    resp.raise_for_status()
    platforms = resp.json().get("Platforms", [])
    print(f"[*] 发现 {len(platforms)} 个平台")
    for p in platforms:
        print(f"  {p.get('general', {}).get('name', '未知')} - "
              f"活跃: {p.get('general', {}).get('active', False)}")
    return platforms


def check_jit_sessions(base_url, headers, days=7):
    """检查最近的特权会话是否符合 JIT 合规要求。"""
    url = f"{base_url}/api/LiveSessions"
    resp = requests.get(url, headers=headers, verify=False, timeout=30)
    resp.raise_for_status()
    sessions = resp.json().get("LiveSessions", [])
    print(f"[*] 活跃特权会话数: {len(sessions)}")
    long_sessions = []
    for s in sessions:
        duration = s.get("Duration", 0)
        if duration > 3600:
            long_sessions.append({
                "user": s.get("User"), "target": s.get("AccountName"),
                "duration_sec": duration, "severity": "MEDIUM",
            })
            print(f"  [!] 长时间会话: {s.get('User')} -> {s.get('AccountName')} "
                  f"（{duration // 60} 分钟）")
    return long_sessions


def audit_accounts_standing_access(base_url, headers):
    """查找启用了常设（非 JIT）访问的特权账户。"""
    url = f"{base_url}/api/Accounts"
    params = {"limit": 100, "offset": 0}
    resp = requests.get(url, headers=headers, params=params, verify=False, timeout=30)
    resp.raise_for_status()
    accounts = resp.json().get("value", [])
    findings = []
    for a in accounts:
        props = a.get("platformAccountProperties", {})
        if not props.get("JITEnabled", False):
            findings.append({
                "account": a.get("name"), "safe": a.get("safeName"),
                "platform": a.get("platformId"), "issue": "未启用 JIT",
                "severity": "HIGH",
            })
    print(f"[*] 未启用 JIT 的账户: {len(findings)}/{len(accounts)}")
    return findings


def generate_report(safe_findings, session_findings, account_findings, output_path):
    """生成 ZSP 合规审计报告。"""
    report = {
        "audit_date": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "standing_access_findings": len(safe_findings),
            "long_session_findings": len(session_findings),
            "non_jit_accounts": len(account_findings),
        },
        "safe_findings": safe_findings,
        "session_findings": session_findings,
        "account_findings": account_findings,
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 报告已保存至 {output_path}")


def main():
    parser = argparse.ArgumentParser(description="CyberArk 零常设权限审计代理")
    parser.add_argument("action", choices=["safes", "audit-safe", "platforms",
                                           "sessions", "accounts", "full-audit"])
    parser.add_argument("--url", required=True, help="CyberArk PVWA 基础 URL")
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--safe", help="要审计的特定保险箱名称")
    parser.add_argument("-o", "--output", default="zsp_audit.json")
    args = parser.parse_args()

    headers = authenticate(args.url, args.username, args.password)
    if args.action == "safes":
        list_safes(args.url, headers)
    elif args.action == "audit-safe" and args.safe:
        audit_safe_members(args.url, headers, args.safe)
    elif args.action == "platforms":
        list_platforms(args.url, headers)
    elif args.action == "sessions":
        check_jit_sessions(args.url, headers)
    elif args.action == "accounts":
        audit_accounts_standing_access(args.url, headers)
    elif args.action == "full-audit":
        safes = list_safes(args.url, headers)
        sf = []
        for s in safes:
            sf.extend(audit_safe_members(args.url, headers, s["safeName"]))
        sess = check_jit_sessions(args.url, headers)
        acct = audit_accounts_standing_access(args.url, headers)
        generate_report(sf, sess, acct, args.output)


if __name__ == "__main__":
    main()

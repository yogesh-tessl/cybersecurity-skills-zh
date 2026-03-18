#!/usr/bin/env python3
"""
Azure 服务主体（Service Principal）滥用检测脚本

查询 Microsoft Graph API，检测可疑的服务主体活动，
包括新增凭据、权限提升（privilege escalation）和未授权所有权。
"""

import json
import subprocess
import sys
from datetime import datetime, timedelta


def run_az_cli(args):
    """执行 Azure CLI 命令并返回解析后的 JSON 输出。"""
    cmd = ["az"] + args + ["--output", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr
    try:
        return json.loads(result.stdout) if result.stdout.strip() else {}, None
    except json.JSONDecodeError:
        return result.stdout, None


def check_recent_credential_additions(days=7):
    """检查最近添加了凭据的服务主体。"""
    print(f"[*] 正在检查过去 {days} 天内新增的服务主体凭据...")
    cutoff = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    sps, err = run_az_cli(["ad", "sp", "list", "--all"])
    if err:
        print(f"[!] 列举服务主体时出错：{err}")
        return []

    suspicious = []
    for sp in sps or []:
        display_name = sp.get("displayName", "Unknown")
        app_id = sp.get("appId", "")
        object_id = sp.get("id", "")

        # 检查密码凭据
        for cred in sp.get("passwordCredentials", []):
            start_date = cred.get("startDateTime", "")
            if start_date and start_date > cutoff:
                suspicious.append({
                    "type": "password_credential",
                    "sp_name": display_name,
                    "app_id": app_id,
                    "object_id": object_id,
                    "credential_start": start_date,
                    "credential_end": cred.get("endDateTime", ""),
                    "key_id": cred.get("keyId", "")
                })

        # 检查证书凭据
        for cert in sp.get("keyCredentials", []):
            start_date = cert.get("startDateTime", "")
            if start_date and start_date > cutoff:
                suspicious.append({
                    "type": "certificate_credential",
                    "sp_name": display_name,
                    "app_id": app_id,
                    "object_id": object_id,
                    "credential_start": start_date,
                    "credential_end": cert.get("endDateTime", ""),
                    "key_id": cert.get("keyId", "")
                })

    if suspicious:
        print(f"[!] 发现 {len(suspicious)} 条最近新增的凭据：")
        for item in suspicious:
            print(f"  - [{item['type']}] {item['sp_name']} (AppId: {item['app_id']})")
            print(f"    添加时间：{item['credential_start']}")
    else:
        print("[+] 未发现最近新增的凭据")

    return suspicious


def check_privileged_sp_roles():
    """检查具有特权目录角色的服务主体。"""
    print("\n[*] 正在检查具有特权角色的服务主体...")

    privileged_roles = [
        "Global Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "Privileged Role Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "User Administrator"
    ]

    findings = []
    roles, err = run_az_cli(["rest", "--method", "GET",
                              "--url", "https://graph.microsoft.com/v1.0/directoryRoles"])
    if err:
        print(f"[!] 获取角色时出错：{err}")
        return []

    for role in (roles or {}).get("value", []):
        role_name = role.get("displayName", "")
        role_id = role.get("id", "")

        if role_name not in privileged_roles:
            continue

        members, err = run_az_cli(["rest", "--method", "GET",
                                    "--url", f"https://graph.microsoft.com/v1.0/directoryRoles/{role_id}/members"])
        if err:
            continue

        for member in (members or {}).get("value", []):
            odata_type = member.get("@odata.type", "")
            if "servicePrincipal" in odata_type:
                findings.append({
                    "role": role_name,
                    "sp_name": member.get("displayName", "Unknown"),
                    "sp_id": member.get("id", ""),
                    "app_id": member.get("appId", "")
                })

    if findings:
        print(f"[!] 发现 {len(findings)} 个具有特权角色的服务主体：")
        for f in findings:
            print(f"  - {f['sp_name']} 拥有角色：{f['role']}")
    else:
        print("[+] 未发现具有特权角色的服务主体")

    return findings


def check_sp_ownership():
    """识别所有者为非管理员的应用程序（潜在的滥用向量）。"""
    print("\n[*] 正在检查应用程序所有权以识别潜在滥用向量...")

    apps, err = run_az_cli(["ad", "app", "list", "--all"])
    if err:
        print(f"[!] 列举应用程序时出错：{err}")
        return []

    risky_ownership = []
    for app in apps or []:
        app_name = app.get("displayName", "Unknown")
        app_id = app.get("appId", "")
        object_id = app.get("id", "")

        owners, err = run_az_cli(["rest", "--method", "GET",
                                   "--url", f"https://graph.microsoft.com/v1.0/applications/{object_id}/owners"])
        if err:
            continue

        owner_list = (owners or {}).get("value", [])
        if len(owner_list) > 3:  # 标记所有者过多的应用程序
            risky_ownership.append({
                "app_name": app_name,
                "app_id": app_id,
                "owner_count": len(owner_list),
                "owners": [o.get("userPrincipalName", o.get("displayName", "Unknown")) for o in owner_list]
            })

    if risky_ownership:
        print(f"[!] 发现 {len(risky_ownership)} 个所有者过多的应用程序：")
        for item in risky_ownership:
            print(f"  - {item['app_name']}：{item['owner_count']} 个所有者")
    else:
        print("[+] 未发现所有者过多的应用程序")

    return risky_ownership


def generate_detection_report(cred_findings, role_findings, ownership_findings):
    """生成综合检测报告。"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
{'='*60}
Azure 服务主体滥用检测报告
生成时间：{timestamp}
{'='*60}

## 摘要
- 最近新增凭据：{len(cred_findings)}
- 特权角色分配：{len(role_findings)}
- 高风险应用程序所有权：{len(ownership_findings)}
- 总体风险：{'HIGH' if cred_findings or role_findings else 'LOW'}
"""

    if cred_findings:
        report += "\n## 最近新增凭据\n"
        for f in cred_findings:
            report += f"  [{f['type']}] {f['sp_name']} - 添加于 {f['credential_start']}\n"

    if role_findings:
        report += "\n## 具有特权角色的服务主体\n"
        for f in role_findings:
            report += f"  {f['sp_name']} -> {f['role']}\n"

    if ownership_findings:
        report += "\n## 高风险应用程序所有权\n"
        for f in ownership_findings:
            report += f"  {f['app_name']} - {f['owner_count']} 个所有者\n"

    print(report)
    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Azure 服务主体滥用检测")
    parser.add_argument("--days", type=int, default=7, help="回溯天数")
    parser.add_argument("--credentials", action="store_true", help="检查最近新增的凭据")
    parser.add_argument("--roles", action="store_true", help="检查特权角色分配")
    parser.add_argument("--ownership", action="store_true", help="检查应用程序所有权")
    parser.add_argument("--full", action="store_true", help="运行所有检查")
    parser.add_argument("--output", type=str, help="将报告保存到文件")

    args = parser.parse_args()

    cred_findings = []
    role_findings = []
    ownership_findings = []

    if args.full or args.credentials:
        cred_findings = check_recent_credential_additions(args.days)
    if args.full or args.roles:
        role_findings = check_privileged_sp_roles()
    if args.full or args.ownership:
        ownership_findings = check_sp_ownership()

    if args.full or (args.credentials and args.roles):
        report = generate_detection_report(cred_findings, role_findings, ownership_findings)
        if args.output:
            with open(args.output, "w") as f:
                f.write(report)
            print(f"\n[+] 报告已保存到 {args.output}")

#!/usr/bin/env python3
"""
Okta 云身份管理代理
使用 Okta Python SDK 审计 Okta 租户配置，包括 SSO 应用、MFA 策略、生命周期规则和用户预配置状态。
"""

import json
import os
import sys
from datetime import datetime, timezone

from okta.client import Client as OktaClient


async def get_okta_client(org_url: str, api_token: str) -> OktaClient:
    """初始化 Okta SDK 客户端。"""
    config = {
        "orgUrl": org_url,
        "token": api_token,
    }
    return OktaClient(config)


async def audit_users(client: OktaClient) -> dict:
    """审计用户账户的安全问题。"""
    users, _, _ = await client.list_users()
    total = len(users)
    active = 0
    suspended = 0
    deprovisioned = 0
    no_mfa = []
    stale_users = []

    for user in users:
        status = user.status
        if status == "ACTIVE":
            active += 1
        elif status == "SUSPENDED":
            suspended += 1
        elif status == "DEPROVISIONED":
            deprovisioned += 1

        factors, _, _ = await client.list_factors(user.id)  # okta.client.list_factors(userId)
        if not factors:
            no_mfa.append({
                "user_id": user.id,
                "login": user.profile.login,
                "status": status,
            })

        if user.last_login:
            last = datetime.fromisoformat(user.last_login.replace("Z", "+00:00"))
            days_inactive = (datetime.now(timezone.utc) - last).days
            if days_inactive > 90:
                stale_users.append({
                    "login": user.profile.login,
                    "days_inactive": days_inactive,
                    "status": status,
                })

    return {
        "total_users": total,
        "active": active,
        "suspended": suspended,
        "deprovisioned": deprovisioned,
        "users_without_mfa": no_mfa,
        "stale_users_90d": stale_users,
    }


async def audit_applications(client: OktaClient) -> dict:
    """审计 SSO 应用集成。"""
    apps, _, _ = await client.list_applications()
    app_details = []

    for app in apps:
        sign_on = getattr(app, "signOnMode", "unknown")
        app_details.append({
            "id": app.id,
            "label": app.label,
            "status": app.status,
            "sign_on_mode": sign_on,
            "created": str(getattr(app, "created", "")),
        })

    saml_apps = [a for a in app_details if "SAML" in a["sign_on_mode"].upper()]
    oidc_apps = [a for a in app_details if "OPENID" in a["sign_on_mode"].upper()]
    inactive_apps = [a for a in app_details if a["status"] != "ACTIVE"]

    return {
        "total_apps": len(app_details),
        "saml_apps": len(saml_apps),
        "oidc_apps": len(oidc_apps),
        "inactive_apps": len(inactive_apps),
        "applications": app_details,
    }


async def audit_policies(client: OktaClient) -> dict:
    """审计认证和登录策略。"""
    policies, _, _ = await client.list_policies({"type": "OKTA_SIGN_ON"})
    policy_details = []

    for policy in policies:
        rules, _, _ = await client.list_policy_rules(policy.id)
        rule_details = []
        for rule in rules:
            rule_details.append({
                "name": rule.name,
                "status": rule.status,
                "type": getattr(rule, "type", "unknown"),
            })

        policy_details.append({
            "id": policy.id,
            "name": policy.name,
            "status": policy.status,
            "rules_count": len(rules),
            "rules": rule_details,
        })

    mfa_policies, _, _ = await client.list_policies({"type": "MFA_ENROLL"})
    mfa_details = []
    for policy in mfa_policies:
        mfa_details.append({
            "id": policy.id,
            "name": policy.name,
            "status": policy.status,
        })

    return {
        "sign_on_policies": policy_details,
        "mfa_enrollment_policies": mfa_details,
    }


async def audit_groups(client: OktaClient) -> dict:
    """审计组成员关系和分配。"""
    groups, _, _ = await client.list_groups()
    group_details = []

    for group in groups:
        members, _, _ = await client.list_group_users(group.id)
        group_details.append({
            "id": group.id,
            "name": group.profile.name,
            "type": group.type,
            "member_count": len(members),
        })

    return {
        "total_groups": len(group_details),
        "groups": group_details,
    }


def generate_report(users: dict, apps: dict, policies: dict, groups: dict) -> str:
    """生成 Okta 身份审计报告。"""
    lines = [
        "OKTA 云身份审计报告",
        "=" * 50,
        f"报告日期: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "用户清单:",
        f"  总用户数: {users['total_users']}",
        f"  活跃: {users['active']}  暂停: {users['suspended']}  已停用: {users['deprovisioned']}",
        f"  未注册 MFA 的用户: {len(users['users_without_mfa'])}",
        f"  不活跃用户（90+ 天）: {len(users['stale_users_90d'])}",
        "",
        "应用集成:",
        f"  总应用数: {apps['total_apps']}",
        f"  SAML SSO: {apps['saml_apps']}  OIDC: {apps['oidc_apps']}",
        f"  不活跃应用: {apps['inactive_apps']}",
        "",
        "策略:",
        f"  登录策略数: {len(policies['sign_on_policies'])}",
        f"  MFA 注册策略数: {len(policies['mfa_enrollment_policies'])}",
        "",
        "组:",
        f"  总组数: {groups['total_groups']}",
        "",
        "问题:",
    ]

    issues = []
    if users["users_without_mfa"]:
        issues.append(f"[高] {len(users['users_without_mfa'])} 个用户未注册 MFA")
    if users["stale_users_90d"]:
        issues.append(f"[中] {len(users['stale_users_90d'])} 个用户超过 90 天未活跃")
    if apps["inactive_apps"]:
        issues.append(f"[低] {apps['inactive_apps']} 个不活跃的应用集成")

    for issue in issues:
        lines.append(f"  {issue}")

    return "\n".join(lines)


async def main():
    org_url = os.getenv("OKTA_ORG_URL", "https://your-org.okta.com")
    api_token = os.getenv("OKTA_API_TOKEN", "")

    if not api_token:
        print("[!] 请设置 OKTA_API_TOKEN 环境变量")
        sys.exit(1)

    print(f"[*] 连接到 Okta: {org_url}")
    client = await get_okta_client(org_url, api_token)

    users = await audit_users(client)
    apps = await audit_applications(client)
    policies = await audit_policies(client)
    groups = await audit_groups(client)

    report = generate_report(users, apps, policies, groups)
    print(report)

    output = f"okta_audit_{datetime.now(timezone.utc).strftime('%Y%m%d')}.json"
    with open(output, "w") as f:
        json.dump({"users": users, "apps": apps, "policies": policies, "groups": groups}, f, indent=2, default=str)
    print(f"\n[*] 结果已保存到 {output}")


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())

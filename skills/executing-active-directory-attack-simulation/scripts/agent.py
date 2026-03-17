#!/usr/bin/env python3
# 仅用于实验室/CTF 环境中的授权测试
"""使用 Impacket 和 ldap3 的 Active Directory 攻击模拟 agent。"""

import argparse
import sys
import json
import logging
from datetime import datetime

try:
    from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
    from impacket.krb5 import constants as krb5_constants
    from impacket.krb5.types import Principal, KerberosTime
    from impacket.smbconnection import SMBConnection
    from impacket import version as impacket_version
    from impacket.dcerpc.v5 import samr, transport
    from impacket.examples.GetUserSPNs import GetUserSPNs
    from impacket.examples.GetNPUsers import GetNPUsers
except ImportError:
    sys.exit("需要 impacket：pip install impacket")

try:
    import ldap3
    from ldap3 import Server, Connection, ALL, SUBTREE
except ImportError:
    sys.exit("需要 ldap3：pip install ldap3")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def ldap_enum_users(dc_ip: str, domain: str, username: str, password: str) -> list:
    """通过 LDAP 枚举域用户，返回带 SPN 和无预身份验证的账户。"""
    base_dn = ",".join(f"DC={part}" for part in domain.split("."))
    server = Server(dc_ip, get_info=ALL, use_ssl=False)
    conn = Connection(server, user=f"{domain}\\{username}", password=password, auto_bind=True)

    conn.search(
        base_dn,
        "(objectClass=user)",
        search_scope=SUBTREE,
        attributes=[
            "sAMAccountName", "servicePrincipalName", "userAccountControl",
            "memberOf", "adminCount", "pwdLastSet", "lastLogon",
        ],
    )
    users = []
    for entry in conn.entries:
        uac = int(str(entry.userAccountControl)) if entry.userAccountControl else 0
        spn_list = list(entry.servicePrincipalName) if entry.servicePrincipalName else []
        no_preauth = bool(uac & 0x400000)
        users.append({
            "samaccountname": str(entry.sAMAccountName),
            "spns": spn_list,
            "no_preauth": no_preauth,
            "admin_count": str(entry.adminCount) if entry.adminCount else "0",
        })
    conn.unbind()
    logger.info("通过 LDAP 枚举了 %d 个域用户", len(users))
    return users


def find_kerberoastable(users: list) -> list:
    """过滤设置了服务主体名称的用户（可 Kerberoastable）。"""
    targets = [u for u in users if u["spns"]]
    logger.info("发现 %d 个可 Kerberoastable 的账户", len(targets))
    return targets


def find_asrep_roastable(users: list) -> list:
    """过滤禁用了 Kerberos 预身份验证的用户。"""
    targets = [u for u in users if u["no_preauth"]]
    logger.info("发现 %d 个可 AS-REP Roastable 的账户", len(targets))
    return targets


def enum_groups(dc_ip: str, domain: str, username: str, password: str) -> dict:
    """通过 LDAP 枚举高价值组的成员关系。"""
    base_dn = ",".join(f"DC={part}" for part in domain.split("."))
    server = Server(dc_ip, get_info=ALL)
    conn = Connection(server, user=f"{domain}\\{username}", password=password, auto_bind=True)

    high_value_groups = [
        "Domain Admins", "Enterprise Admins", "Schema Admins",
        "Backup Operators", "Account Operators",
    ]
    results = {}
    for group_name in high_value_groups:
        conn.search(
            base_dn,
            f"(&(objectClass=group)(cn={group_name}))",
            attributes=["member"],
        )
        members = []
        if conn.entries:
            members = list(conn.entries[0].member) if conn.entries[0].member else []
        results[group_name] = members
        logger.info("组 '%s' 有 %d 个成员", group_name, len(members))

    conn.unbind()
    return results


def check_smb_signing(target_ip: str) -> bool:
    """检查目标主机是否要求 SMB 签名。"""
    try:
        smb = SMBConnection(target_ip, target_ip, sess_port=445, timeout=5)
        smb.negotiateSession()
        signing = smb.isSigningRequired()
        smb.close()
        return signing
    except Exception as exc:
        logger.warning("SMB 连接 %s 失败：%s", target_ip, exc)
        return True


def generate_report(users: list, groups: dict, dc_ip: str) -> dict:
    """将 AD 评估发现汇总为结构化报告。"""
    kerberoastable = find_kerberoastable(users)
    asrep = find_asrep_roastable(users)
    smb_signing = check_smb_signing(dc_ip)

    report = {
        "assessment_date": datetime.utcnow().isoformat(),
        "total_users": len(users),
        "kerberoastable_accounts": [u["samaccountname"] for u in kerberoastable],
        "asrep_roastable_accounts": [u["samaccountname"] for u in asrep],
        "high_value_groups": {g: len(m) for g, m in groups.items()},
        "dc_smb_signing_required": smb_signing,
        "risk_summary": [],
    }
    if kerberoastable:
        report["risk_summary"].append(
            f"严重：{len(kerberoastable)} 个账户可被 Kerberoastable"
        )
    if asrep:
        report["risk_summary"].append(
            f"高危：{len(asrep)} 个账户缺少 Kerberos 预身份验证"
        )
    if not smb_signing:
        report["risk_summary"].append("高危：域控制器未要求 SMB 签名 - 中继攻击可行")
    return report


def main():
    parser = argparse.ArgumentParser(description="AD 攻击模拟 Agent")
    parser.add_argument("--dc-ip", required=True, help="域控制器 IP")
    parser.add_argument("--domain", required=True, help="域 FQDN（例如 corp.local）")
    parser.add_argument("--username", required=True, help="低权限域用户名")
    parser.add_argument("--password", required=True, help="域用户密码")
    parser.add_argument("--output", default="ad_assessment.json", help="输出 JSON 报告路径")
    args = parser.parse_args()

    logger.info("开始对 %s 执行 AD 攻击模拟", args.domain)
    users = ldap_enum_users(args.dc_ip, args.domain, args.username, args.password)
    groups = enum_groups(args.dc_ip, args.domain, args.username, args.password)
    report = generate_report(users, groups, args.dc_ip)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

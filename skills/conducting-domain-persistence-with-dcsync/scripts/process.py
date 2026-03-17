#!/usr/bin/env python3
"""
DCSync 权限审计与哈希分析脚本

审计 AD 环境中具有 DCSync 权限的账户，
并分析转储的凭据数据。仅供授权红队演练使用。
"""

import sys
import os
import re
import json
from datetime import datetime
from collections import defaultdict


REPLICATION_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
}


def parse_secretsdump_output(filepath: str) -> dict:
    """解析 Impacket secretsdump.py 的输出以提取哈希。"""
    results = {
        "ntds_hashes": [],
        "kerberos_keys": [],
        "cleartext_passwords": [],
        "machine_accounts": [],
        "user_accounts": [],
        "krbtgt_hash": None,
        "admin_hash": None
    }

    try:
        with open(filepath, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"文件未找到: {filepath}")
        return results

    ntds_pattern = re.compile(r"^(.+?):([\d]+):([a-fA-F0-9]{32}):([a-fA-F0-9]{32}):::")
    cleartext_pattern = re.compile(r"^(.+?):CLEARTEXT:(.+)$")

    for line in lines:
        line = line.strip()

        ntds_match = ntds_pattern.match(line)
        if ntds_match:
            username = ntds_match.group(1)
            rid = ntds_match.group(2)
            lm_hash = ntds_match.group(3)
            nt_hash = ntds_match.group(4)

            entry = {
                "username": username,
                "rid": rid,
                "lm_hash": lm_hash,
                "nt_hash": nt_hash,
                "is_machine": username.endswith("$")
            }

            results["ntds_hashes"].append(entry)

            if entry["is_machine"]:
                results["machine_accounts"].append(entry)
            else:
                results["user_accounts"].append(entry)

            if username.lower() == "krbtgt":
                results["krbtgt_hash"] = entry
            elif username.lower() == "administrator":
                results["admin_hash"] = entry

        cleartext_match = cleartext_pattern.match(line)
        if cleartext_match:
            results["cleartext_passwords"].append({
                "username": cleartext_match.group(1),
                "password": cleartext_match.group(2)
            })

    return results


def analyze_password_reuse(hashes: list) -> dict:
    """识别跨账户的密码复用。"""
    hash_groups = defaultdict(list)

    for entry in hashes:
        if entry["nt_hash"] != "31d6cfe0d16ae931b73c59d7e0c089c0":  # 跳过空密码
            hash_groups[entry["nt_hash"]].append(entry["username"])

    reuse = {nt_hash: users for nt_hash, users in hash_groups.items() if len(users) > 1}
    return reuse


def generate_dcsync_report(results: dict, source_file: str) -> str:
    """生成 DCSync 凭据分析报告。"""
    report = [
        "=" * 70,
        "DCSync 凭据分析报告",
        f"生成时间: {datetime.now().isoformat()}",
        f"来源: {source_file}",
        "=" * 70,
        "",
        "[摘要]",
        f"  总哈希数: {len(results['ntds_hashes'])}",
        f"  用户账户: {len(results['user_accounts'])}",
        f"  计算机账户: {len(results['machine_accounts'])}",
        f"  明文密码: {len(results['cleartext_passwords'])}",
        ""
    ]

    # KRBTGT 哈希（最关键）
    if results["krbtgt_hash"]:
        report.append("[严重] 已恢复 KRBTGT 哈希:")
        report.append(f"  NT 哈希: {results['krbtgt_hash']['nt_hash']}")
        report.append("  影响: 可创建黄金票据")
        report.append("")

    # Administrator 哈希
    if results["admin_hash"]:
        report.append("[严重] 已恢复 Administrator 哈希:")
        report.append(f"  NT 哈希: {results['admin_hash']['nt_hash']}")
        report.append("  影响: 可通过哈希传递（Pass-the-Hash）直接获得域管理员访问权限")
        report.append("")

    # 密码复用分析
    reuse = analyze_password_reuse(results["user_accounts"])
    if reuse:
        report.append(f"[高] 检测到密码复用（{len(reuse)} 个共享密码）:")
        for nt_hash, users in list(reuse.items())[:10]:
            report.append(f"  哈希 ...{nt_hash[-8:]}: {', '.join(users[:5])}")
        report.append("")

    # 明文密码
    if results["cleartext_passwords"]:
        report.append(f"[高] 发现明文密码（{len(results['cleartext_passwords'])} 个）:")
        for entry in results["cleartext_passwords"][:10]:
            report.append(f"  {entry['username']}: [已编辑]")
        report.append("")

    report.extend([
        "[持久化机会]",
        "  1. 黄金票据: 使用 KRBTGT 哈希实现无限期域访问",
        "  2. 银票据: 使用计算机账户哈希进行服务模拟",
        "  3. 哈希传递: 使用 NT 哈希实现即时横向移动",
        "  4. 密码破解: 离线破解用户哈希",
        "",
        "=" * 70
    ])

    return "\n".join(report)


def main():
    """主入口。"""
    if len(sys.argv) < 2:
        print("用法: python process.py <secretsdump_output.txt>")
        return

    source_file = sys.argv[1]
    results = parse_secretsdump_output(source_file)

    if not results["ntds_hashes"]:
        print("输入文件中未找到 NTDS 哈希。")
        return

    report = generate_dcsync_report(results, source_file)
    print(report)

    report_file = f"dcsync_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_file, "w") as f:
        f.write(report)
    print(f"\n报告已保存至: {report_file}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""使用 MITRE ATT&CK、attackcti 和 osquery 进行 APT 威胁猎捕的 Agent。"""

import json
import sys
import argparse
from datetime import datetime, timedelta

try:
    from attackcti import attack_client
except ImportError:
    print("请安装 attackcti：pip install attackcti")
    sys.exit(1)


def get_apt_group_ttps(group_name):
    """从 MITRE ATT&CK 获取特定 APT 组织的 TTP。"""
    client = attack_client()
    groups = client.get_groups()
    target = None
    for g in groups:
        aliases = [a.lower() for a in g.get("aliases", [])]
        if group_name.lower() in g["name"].lower() or group_name.lower() in aliases:
            target = g
            break
    if not target:
        print(f"[!] 在 ATT&CK 中未找到组织 '{group_name}'")
        return None
    techniques = client.get_techniques_used_by_group(target)
    return {"group": target["name"], "id": target["external_references"][0]["external_id"],
            "techniques": [{"id": t["external_references"][0]["external_id"],
                            "name": t["name"],
                            "tactic": [p["phase_name"] for p in t.get("kill_chain_phases", [])]}
                           for t in techniques]}


def generate_osquery_hunts(techniques):
    """为检测到的 ATT&CK 技术生成 osquery 猎捕查询。"""
    query_map = {
        "T1059": ("进程执行（命令和脚本解释器）",
                  "SELECT pid, name, cmdline, path, parent FROM processes "
                  "WHERE name IN ('powershell.exe','cmd.exe','wscript.exe','cscript.exe','bash','python');"),
        "T1053": ("计划任务/作业持久化",
                  "SELECT name, action, path, enabled, last_run_time FROM scheduled_tasks "
                  "WHERE enabled=1 AND action NOT LIKE '%System32%';"),
        "T1547": ("启动/登录自动启动执行",
                  "SELECT name, path, source FROM autoexec;"),
        "T1071": ("应用层协议 C2",
                  "SELECT pid, remote_address, remote_port, local_port FROM process_open_sockets "
                  "WHERE remote_port IN (443, 8443, 8080, 4443) AND family=2;"),
        "T1055": ("进程注入",
                  "SELECT pid, name, cmdline FROM processes WHERE on_disk=0;"),
        "T1003": ("OS 凭据转储",
                  "SELECT pid, name, cmdline FROM processes "
                  "WHERE name IN ('mimikatz.exe','procdump.exe','ntdsutil.exe') "
                  "OR cmdline LIKE '%sekurlsa%' OR cmdline LIKE '%lsass%';"),
        "T1021": ("远程服务横向移动",
                  "SELECT pid, name, cmdline FROM processes "
                  "WHERE name IN ('psexec.exe','wmic.exe','winrm.cmd') "
                  "OR cmdline LIKE '%invoke-command%';"),
        "T1027": ("混淆的文件或信息",
                  "SELECT pid, name, cmdline FROM processes "
                  "WHERE cmdline LIKE '%-enc%' OR cmdline LIKE '%-encodedcommand%';"),
        "T1566": ("网络钓鱼初始访问",
                  "SELECT path, filename, size FROM file "
                  "WHERE directory LIKE '%Downloads%' "
                  "AND (filename LIKE '%.iso' OR filename LIKE '%.img' OR filename LIKE '%.lnk');"),
        "T1218": ("签名二进制代理执行",
                  "SELECT pid, name, cmdline, parent FROM processes "
                  "WHERE name IN ('mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe');"),
    }
    hunts = []
    for tech in techniques:
        tech_id = tech["id"].split(".")[0]
        if tech_id in query_map:
            desc, query = query_map[tech_id]
            hunts.append({"technique": tech["id"], "name": tech["name"],
                          "description": desc, "osquery": query})
    return hunts


def generate_sigma_rule(technique_id, technique_name, tactic):
    """为给定技术生成 Sigma 检测规则。"""
    return {
        "title": f"检测 {technique_name}（{technique_id}）",
        "status": "experimental",
        "description": f"检测可能的 {technique_name} 活动，映射到 {technique_id}",
        "references": [f"https://attack.mitre.org/techniques/{technique_id.replace('.','/')}/"],
        "tags": [f"attack.{t}" for t in tactic] + [f"attack.{technique_id.lower()}"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": {"technique_id": technique_id}, "condition": "selection"},
        "level": "medium",
    }


def build_hunt_report(group_name):
    """为 APT 组织构建完整的威胁猎捕报告。"""
    print(f"\n{'='*70}")
    print(f"  APT 威胁猎捕报告")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*70}\n")

    print(f"[*] 正在查询 MITRE ATT&CK，组织：{group_name}")
    group_data = get_apt_group_ttps(group_name)
    if not group_data:
        return

    print(f"[+] 已找到：{group_data['group']}（{group_data['id']}）")
    print(f"[+] 已映射技术：{len(group_data['techniques'])} 个\n")

    print(f"--- 技术覆盖 ---")
    tactic_counts = {}
    for t in group_data["techniques"]:
        print(f"  [{t['id']}] {t['name']} -> {', '.join(t['tactic'])}")
        for tac in t["tactic"]:
            tactic_counts[tac] = tactic_counts.get(tac, 0) + 1

    print(f"\n--- 战术分布 ---")
    for tac, count in sorted(tactic_counts.items(), key=lambda x: -x[1]):
        bar = "#" * count
        print(f"  {tac:<30} {bar}（{count}）")

    print(f"\n--- osquery 猎捕查询 ---")
    hunts = generate_osquery_hunts(group_data["techniques"])
    if hunts:
        for h in hunts:
            print(f"\n  技术：{h['technique']} - {h['description']}")
            print(f"  查询：{h['osquery']}")
    else:
        print("  该组织技术没有匹配的 osquery 猎捕。")

    print(f"\n--- Sigma 规则 ---")
    for t in group_data["techniques"][:5]:
        rule = generate_sigma_rule(t["id"], t["name"], t["tactic"])
        print(f"\n  规则：{rule['title']}")
        print(f"  标签：{', '.join(rule['tags'])}")
        print(f"  级别：{rule['level']}")

    print(f"\n--- 猎捕建议 ---")
    print(f"  1. 通过集群管理器在所有终端执行 osquery 猎捕")
    print(f"  2. 在 SIEM 中搜索过去 90 天的技术指标")
    print(f"  3. 验证 EDR 遥测涵盖所有 {len(group_data['techniques'])} 个技术")
    print(f"  4. 与网络日志（Zeek/Suricata）交叉参考，检查 C2 模式")
    print(f"  5. 使用菱形模型分析框架记录发现")
    print(f"\n{'='*70}\n")

    return group_data


def main():
    parser = argparse.ArgumentParser(description="APT 威胁猎捕 Agent")
    parser.add_argument("--group", default="APT29", help="APT 组织名称（例如 APT29、APT28、Lazarus）")
    parser.add_argument("--output", help="将报告保存到 JSON 文件")
    args = parser.parse_args()

    report = build_hunt_report(args.group)
    if report and args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] JSON 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

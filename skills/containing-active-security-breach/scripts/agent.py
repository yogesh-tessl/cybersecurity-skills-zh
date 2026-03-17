#!/usr/bin/env python3
"""活跃安全攻陷遏制 Agent，用于自动化响应措施。"""

import json
import sys
import argparse
import subprocess
from datetime import datetime

try:
    import requests
except ImportError:
    print("请安装: pip install requests")
    sys.exit(1)


def isolate_host_crowdstrike(api_base, api_token, device_id):
    """通过 CrowdStrike Falcon API 隔离受攻陷主机。"""
    headers = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}
    resp = requests.post(f"{api_base}/devices/entities/devices-actions/v2",
                         params={"action_name": "contain"},
                         headers=headers,
                         json={"ids": [device_id]})
    return {"action": "host_isolation", "device_id": device_id,
            "status": resp.status_code, "response": resp.json()}


def disable_ad_account(username, domain_controller):
    """通过 PowerShell 禁用受攻陷的 AD 账号。"""
    cmd = ["powershell", "-Command",
           f"Disable-ADAccount -Identity '{username}' -Server '{domain_controller}' -Confirm:$false"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return {"action": "disable_account", "username": username,
                "status": "success" if result.returncode == 0 else "failed",
                "output": result.stderr[:200] if result.stderr else ""}
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return {"action": "disable_account", "status": "error", "error": str(e)}


def block_ip_firewall(ip_address):
    """在网络防火墙阻断攻击者 IP。"""
    cmd = ["powershell", "-Command",
           f"New-NetFirewallRule -DisplayName 'IR-Block-{ip_address}' -Direction Inbound "
           f"-Action Block -RemoteAddress '{ip_address}' -Profile Any"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return {"action": "block_ip", "ip": ip_address,
                "status": "success" if result.returncode == 0 else "failed"}
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return {"action": "block_ip", "status": "error", "error": str(e)}


def generate_containment_checklist(incident_type):
    """根据事件类型生成遏制检查清单。"""
    checklists = {
        "ransomware": [
            {"step": 1, "action": "将受影响主机与网络隔离", "priority": "CRITICAL"},
            {"step": 2, "action": "禁用受攻陷的用户账号", "priority": "CRITICAL"},
            {"step": 3, "action": "在防火墙阻断 C2 IP 和域名", "priority": "HIGH"},
            {"step": 4, "action": "在重建前保全取证证据", "priority": "HIGH"},
            {"step": 5, "action": "两次重置 Kerberos KRBTGT 密码", "priority": "HIGH"},
            {"step": 6, "action": "撤销活跃的 VPN 和远程访问会话", "priority": "HIGH"},
            {"step": 7, "action": "通知法律团队和高管领导层", "priority": "MEDIUM"},
        ],
        "data_breach": [
            {"step": 1, "action": "识别并隔离外泄通道", "priority": "CRITICAL"},
            {"step": 2, "action": "撤销受攻陷的 API 密钥和令牌", "priority": "CRITICAL"},
            {"step": 3, "action": "阻断参与外泄的外部 IP", "priority": "HIGH"},
            {"step": 4, "action": "保全日志和网络捕获", "priority": "HIGH"},
            {"step": 5, "action": "评估暴露数据的范围", "priority": "HIGH"},
            {"step": 6, "action": "与法律团队确认泄露通知要求", "priority": "MEDIUM"},
        ],
        "account_compromise": [
            {"step": 1, "action": "立即禁用受攻陷账号", "priority": "CRITICAL"},
            {"step": 2, "action": "撤销所有活跃会话和令牌", "priority": "CRITICAL"},
            {"step": 3, "action": "重置密码和 MFA 注册", "priority": "HIGH"},
            {"step": 4, "action": "检查近期账号活动和访问日志", "priority": "HIGH"},
            {"step": 5, "action": "检查持久化机制（转发规则、OAuth 应用）", "priority": "HIGH"},
        ],
    }
    return checklists.get(incident_type, checklists["ransomware"])


def run_containment(incident_type="ransomware"):
    """执行攻陷遏制规划。"""
    print(f"\n{'='*60}")
    print(f"  活跃攻陷遏制")
    print(f"  事件类型: {incident_type}")
    print(f"  生成时间: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    checklist = generate_containment_checklist(incident_type)
    print(f"--- 遏制检查清单 ---")
    for item in checklist:
        print(f"  [{item['priority']}] 步骤 {item['step']}: {item['action']}")

    return {"incident_type": incident_type, "checklist": checklist}


def main():
    parser = argparse.ArgumentParser(description="攻陷遏制 Agent")
    parser.add_argument("--incident-type", choices=["ransomware", "data_breach", "account_compromise"],
                        default="ransomware", help="事件类型")
    parser.add_argument("--isolate-host", help="要隔离的 CrowdStrike 设备 ID")
    parser.add_argument("--disable-account", help="要禁用的 AD 用户名")
    parser.add_argument("--block-ip", help="要阻断的攻击者 IP")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_containment(args.incident_type)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存到 {args.output}")


if __name__ == "__main__":
    main()

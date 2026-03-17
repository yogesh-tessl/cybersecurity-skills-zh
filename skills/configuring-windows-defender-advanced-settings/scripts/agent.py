#!/usr/bin/env python3
"""Windows Defender 高级配置审计代理。"""

import json
import sys
import argparse
import subprocess
from datetime import datetime


def get_defender_status():
    """通过 PowerShell 获取 Windows Defender 状态。"""
    cmd = ["powershell", "-Command", "Get-MpComputerStatus | ConvertTo-Json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return json.loads(result.stdout) if result.stdout.strip() else {"error": "无输出"}
    except (FileNotFoundError, json.JSONDecodeError, subprocess.TimeoutExpired) as e:
        return {"error": str(e)}


def get_defender_preferences():
    """获取 Windows Defender 首选项设置。"""
    cmd = ["powershell", "-Command", "Get-MpPreference | ConvertTo-Json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return json.loads(result.stdout) if result.stdout.strip() else {"error": "无输出"}
    except (FileNotFoundError, json.JSONDecodeError, subprocess.TimeoutExpired) as e:
        return {"error": str(e)}


def audit_asr_rules():
    """审计攻击面缩减规则配置。"""
    cmd = ["powershell", "-Command",
           "Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids | ConvertTo-Json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        rule_ids = json.loads(result.stdout) if result.stdout.strip() else []
    except (FileNotFoundError, json.JSONDecodeError):
        rule_ids = []
    critical_asr_rules = {
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "阻断来自电子邮件和 Webmail 的可执行内容",
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "阻断所有 Office 应用程序创建子进程",
        "3b576869-a4ec-4529-8536-b80a7769e899": "阻断 Office 应用程序创建可执行内容",
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "阻断 Office 应用程序注入代码",
        "d3e037e1-3eb8-44c8-a917-57927947596d": "阻断 JavaScript 或 VBScript 启动已下载内容",
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "阻断执行可能混淆的脚本",
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "阻断 Office 宏调用 Win32 API",
        "56a863a9-875e-4185-98a7-b882c64b5ce5": "阻断滥用易受攻击的已签名驱动程序",
    }
    configured = set(rule_ids) if isinstance(rule_ids, list) else set()
    missing = []
    for rule_id, desc in critical_asr_rules.items():
        if rule_id not in configured:
            missing.append({"rule_id": rule_id, "description": desc, "severity": "HIGH"})
    return {"configured_count": len(configured), "missing_critical": missing}


def check_tamper_protection():
    """检查防篡改保护状态。"""
    cmd = ["powershell", "-Command",
           "(Get-MpComputerStatus).IsTamperProtected"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        enabled = "true" in result.stdout.strip().lower()
        return {"tamper_protection": enabled,
                "severity": "CRITICAL" if not enabled else "INFO"}
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"error": "无法检查防篡改保护状态"}


def run_audit():
    """执行 Windows Defender 审计。"""
    print(f"\n{'='*60}")
    print(f"  WINDOWS DEFENDER 高级设置审计")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    status = get_defender_status()
    print(f"--- DEFENDER 状态 ---")
    if "error" not in status:
        print(f"  实时保护：{status.get('RealTimeProtectionEnabled', 'N/A')}")
        print(f"  行为监控：{status.get('BehaviorMonitorEnabled', 'N/A')}")
        print(f"  云保护：{status.get('OnAccessProtectionEnabled', 'N/A')}")
        print(f"  特征库版本：{status.get('AntivirusSignatureVersion', 'N/A')}")

    asr = audit_asr_rules()
    print(f"\n--- ASR 规则 ---")
    print(f"  已配置：{asr['configured_count']}")
    print(f"  缺少关键规则：{len(asr['missing_critical'])}")
    for rule in asr["missing_critical"][:5]:
        print(f"    [{rule['severity']}] {rule['description']}")

    tamper = check_tamper_protection()
    print(f"\n--- 防篡改保护 ---")
    print(f"  已启用：{tamper.get('tamper_protection', 'N/A')}")

    return {"status": status, "asr": asr, "tamper": tamper}


def main():
    parser = argparse.ArgumentParser(description="Windows Defender 审计代理")
    parser.add_argument("--audit", action="store_true", help="运行完整审计")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    if args.audit:
        report = run_audit()
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"\n[+] 报告已保存至 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

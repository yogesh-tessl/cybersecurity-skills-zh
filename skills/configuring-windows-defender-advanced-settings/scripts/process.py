#!/usr/bin/env python3
"""
Windows Defender 配置审计器

跨终端收集并审计 Microsoft Defender for Endpoint 配置，
识别配置差距并生成合规报告。
"""

import json
import subprocess
import sys
import os
from datetime import datetime


RECOMMENDED_SETTINGS = {
    "RealTimeProtectionEnabled": True,
    "BehaviorMonitoringEnabled": True,
    "IoavProtectionEnabled": True,
    "AntispywareEnabled": True,
    "AntivirusEnabled": True,
    "MAPSReporting": 2,  # 高级
    "SubmitSamplesConsent": 3,  # 发送所有样本
    "PUAProtection": 1,  # 已启用
    "DisableBlockAtFirstSeen": False,
    "CloudBlockLevel": 2,  # 高
    "CloudExtendedTimeout": 50,
    "EnableNetworkProtection": 1,  # 已启用
    "EnableControlledFolderAccess": 1,  # 已启用
    "SignatureUpdateInterval": 1,  # 每小时
}

RECOMMENDED_ASR_RULES = {
    "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550": {"name": "阻止来自电子邮件的可执行内容", "mode": 1},
    "D4F940AB-401B-4EFC-AADC-AD5F3C50688A": {"name": "阻止 Office 子进程", "mode": 1},
    "3B576869-A4EC-4529-8536-B80A7769E899": {"name": "阻止 Office 创建可执行文件", "mode": 1},
    "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84": {"name": "阻止 Office 代码注入", "mode": 1},
    "D3E037E1-3EB8-44C8-A917-57927947596D": {"name": "阻止 JS/VBS 启动可执行文件", "mode": 1},
    "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC": {"name": "阻止混淆脚本", "mode": 1},
    "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B": {"name": "阻止宏调用 Win32 API", "mode": 1},
    "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2": {"name": "阻止 LSASS 凭据窃取", "mode": 1},
    "D1E49AAC-8F56-4280-B9BA-993A6D77406C": {"name": "阻止 PSExec/WMI 进程", "mode": 1},
    "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4": {"name": "阻止不受信任的 USB 进程", "mode": 1},
    "E6DB77E5-3DF2-4CF1-B95A-636979351E5B": {"name": "阻止 WMI 持久化", "mode": 1},
    "56A863A9-875E-4185-98A7-B882C64B5CE5": {"name": "阻止易受攻击的已签名驱动", "mode": 1},
}


def collect_defender_settings() -> dict:
    """通过 PowerShell 收集当前 Defender 配置。"""
    ps_cmd = """
    $prefs = Get-MpPreference
    $status = Get-MpComputerStatus
    $result = @{
        Preferences = @{
            RealTimeProtectionEnabled = $prefs.DisableRealtimeMonitoring -eq $false
            BehaviorMonitoringEnabled = $prefs.DisableBehaviorMonitoring -eq $false
            IoavProtectionEnabled = $prefs.DisableIOAVProtection -eq $false
            AntispywareEnabled = $status.AntispywareEnabled
            AntivirusEnabled = $status.AntivirusEnabled
            MAPSReporting = $prefs.MAPSReporting
            SubmitSamplesConsent = $prefs.SubmitSamplesConsent
            PUAProtection = $prefs.PUAProtection
            DisableBlockAtFirstSeen = $prefs.DisableBlockAtFirstSeen
            CloudBlockLevel = $prefs.CloudBlockLevel
            CloudExtendedTimeout = $prefs.CloudExtendedTimeout
            EnableNetworkProtection = $prefs.EnableNetworkProtection
            EnableControlledFolderAccess = $prefs.EnableControlledFolderAccess
            SignatureUpdateInterval = $prefs.SignatureUpdateInterval
        }
        ASRRules = @{}
        Status = @{
            AMEngineVersion = $status.AMEngineVersion
            AMProductVersion = $status.AMProductVersion
            AntispywareSignatureVersion = $status.AntispywareSignatureVersion
            AntivirusSignatureVersion = $status.AntivirusSignatureVersion
            AntivirusSignatureLastUpdated = $status.AntivirusSignatureLastUpdated.ToString('o')
            FullScanEndTime = if($status.FullScanEndTime) { $status.FullScanEndTime.ToString('o') } else { 'Never' }
            QuickScanEndTime = if($status.QuickScanEndTime) { $status.QuickScanEndTime.ToString('o') } else { 'Never' }
            RealTimeProtectionEnabled = $status.RealTimeProtectionEnabled
            TamperProtectionSource = $status.IsTamperProtected
        }
    }
    $ids = $prefs.AttackSurfaceReductionRules_Ids
    $actions = $prefs.AttackSurfaceReductionRules_Actions
    if ($ids -and $actions) {
        for ($i=0; $i -lt $ids.Count; $i++) {
            $result.ASRRules[$ids[$i].ToString().ToUpper()] = $actions[$i]
        }
    }
    $result | ConvertTo-Json -Depth 3
    """

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            return json.loads(result.stdout)
        else:
            return {"error": result.stderr or "获取 Defender 配置失败"}
    except FileNotFoundError:
        return {"error": "PowerShell 不可用（需要 Windows 系统）"}
    except subprocess.TimeoutExpired:
        return {"error": "PowerShell 命令超时"}
    except json.JSONDecodeError as e:
        return {"error": f"解析 PowerShell 输出失败：{e}"}


def audit_settings(settings: dict) -> dict:
    """将收集到的配置与推荐基线进行审计对比。"""
    findings = {
        "compliant": [],
        "non_compliant": [],
        "asr_rules": {
            "enabled_block": [],
            "enabled_audit": [],
            "disabled": [],
            "missing": [],
        },
        "score": 0.0,
    }

    prefs = settings.get("Preferences", {})
    total_checks = 0
    passed_checks = 0

    for setting, expected in RECOMMENDED_SETTINGS.items():
        total_checks += 1
        actual = prefs.get(setting)

        if actual == expected:
            passed_checks += 1
            findings["compliant"].append({
                "setting": setting,
                "expected": expected,
                "actual": actual,
            })
        else:
            findings["non_compliant"].append({
                "setting": setting,
                "expected": expected,
                "actual": actual,
                "severity": "high" if setting in (
                    "RealTimeProtectionEnabled", "AntivirusEnabled",
                    "EnableNetworkProtection", "MAPSReporting",
                ) else "medium",
            })

    asr_rules = settings.get("ASRRules", {})
    for rule_guid, rule_info in RECOMMENDED_ASR_RULES.items():
        total_checks += 1
        mode = asr_rules.get(rule_guid)

        if mode == 1:
            passed_checks += 1
            findings["asr_rules"]["enabled_block"].append({
                "guid": rule_guid, "name": rule_info["name"],
            })
        elif mode == 2:
            findings["asr_rules"]["enabled_audit"].append({
                "guid": rule_guid, "name": rule_info["name"],
            })
        elif mode == 0:
            findings["asr_rules"]["disabled"].append({
                "guid": rule_guid, "name": rule_info["name"],
            })
        else:
            findings["asr_rules"]["missing"].append({
                "guid": rule_guid, "name": rule_info["name"],
            })

    if total_checks > 0:
        findings["score"] = round((passed_checks / total_checks) * 100, 2)

    return findings


def generate_report(settings: dict, findings: dict, output_path: str) -> None:
    """生成配置审计报告。"""
    report = {
        "report_generated": datetime.utcnow().isoformat() + "Z",
        "defender_status": settings.get("Status", {}),
        "compliance_score": findings["score"],
        "total_compliant": len(findings["compliant"]),
        "total_non_compliant": len(findings["non_compliant"]),
        "asr_summary": {
            "block_mode": len(findings["asr_rules"]["enabled_block"]),
            "audit_mode": len(findings["asr_rules"]["enabled_audit"]),
            "disabled": len(findings["asr_rules"]["disabled"]),
            "not_configured": len(findings["asr_rules"]["missing"]),
        },
        "non_compliant_settings": findings["non_compliant"],
        "asr_details": findings["asr_rules"],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)


if __name__ == "__main__":
    output_dir = sys.argv[1] if len(sys.argv) > 1 else "."

    print("正在收集 Microsoft Defender 配置...")
    settings = collect_defender_settings()

    if "error" in settings:
        print(f"错误：{settings['error']}")
        print("此工具需要安装了 Microsoft Defender for Endpoint 的 Windows 系统。")
        sys.exit(1)

    print("正在与推荐基线进行审计对比...")
    findings = audit_settings(settings)

    report_path = os.path.join(output_dir, "defender_audit_report.json")
    generate_report(settings, findings, report_path)
    print(f"审计报告：{report_path}")

    print(f"\n--- Defender 配置审计 ---")
    print(f"合规评分：{findings['score']}%")
    print(f"合规配置项：{len(findings['compliant'])}")
    print(f"不合规项：{len(findings['non_compliant'])}")
    print(f"\nASR 规则：")
    print(f"  阻止模式：{len(findings['asr_rules']['enabled_block'])}")
    print(f"  审计模式：{len(findings['asr_rules']['enabled_audit'])}")
    print(f"  已禁用：{len(findings['asr_rules']['disabled'])}")
    print(f"  未配置：{len(findings['asr_rules']['missing'])}")

    if findings["non_compliant"]:
        print(f"\n需要修复的不合规配置项：")
        for item in findings["non_compliant"]:
            print(f"  [{item['severity'].upper()}] {item['setting']}：期望={item['expected']}，实际={item['actual']}")

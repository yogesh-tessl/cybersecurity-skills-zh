#!/usr/bin/env python3
"""端点日志无文件攻击检测代理。

通过分析 PowerShell 脚本块日志（事件 4104）、
WMI 持久化事件和 Sysmon 中的反射式 DLL 注入指标，
检测内存攻击。
"""

import argparse
import json
import re
import sys
from datetime import datetime

try:
    import Evtx.Evtx as evtx
except ImportError:
    evtx = None

SUSPICIOUS_PS_PATTERNS = {
    r"Invoke-Expression|IEX\s*\(": ("T1059.001", "HIGH", "动态代码执行"),
    r"Invoke-Mimikatz|Invoke-Kerberoast": ("T1003", "CRITICAL", "凭据窃取工具"),
    r"System\.Reflection\.Assembly.*Load": ("T1620", "HIGH", "反射式程序集加载"),
    r"Net\.WebClient.*Download(String|Data|File)": ("T1105", "HIGH", "远程下载"),
    r"FromBase64String|Convert.*Base64": ("T1140", "MEDIUM", "Base64 解码"),
    r"VirtualAlloc|VirtualProtect|CreateThread": ("T1055", "CRITICAL", "内存注入 API"),
    r"New-Object.*IO\.MemoryStream": ("T1620", "HIGH", "内存流"),
    r"-enc\s|-encodedcommand\s": ("T1027", "HIGH", "编码 PowerShell"),
    r"Invoke-Shellcode|Invoke-ReflectivePEInjection": ("T1055", "CRITICAL", "注入框架"),
    r"Win32_Process.*Create|WMI.*Process": ("T1047", "HIGH", "WMI 进程创建"),
    r"Register-WMI|__EventFilter|__EventConsumer": ("T1546.003", "CRITICAL", "WMI 持久化"),
    r"HKCU:\\.*\\Run|HKLM:\\.*\\Run": ("T1547.001", "HIGH", "注册表运行键"),
    r"Add-MpPreference.*ExclusionPath": ("T1562.001", "HIGH", "Defender 排除项"),
}

WMI_PERSISTENCE_EVENTS = {
    19: "WMI EventFilter 已创建",
    20: "WMI EventConsumer 已创建",
    21: "WMI EventConsumerToFilter 绑定",
}


def parse_powershell_scriptblock(filepath):
    if evtx is None:
        return {"error": "python-evtx 未安装：pip install python-evtx"}
    findings = []
    with evtx.Evtx(filepath) as log:
        for record in log.records():
            xml = record.xml()
            if "<EventID>4104</EventID>" not in xml:
                continue
            script_block = re.search(r'<Data Name="ScriptBlockText">([^<]+)', xml)
            if not script_block:
                continue
            script = script_block.group(1)
            time_match = re.search(r'SystemTime="([^"]+)"', xml)

            for pattern, (mitre, severity, desc) in SUSPICIOUS_PS_PATTERNS.items():
                if re.search(pattern, script, re.IGNORECASE):
                    findings.append({
                        "event_id": 4104,
                        "timestamp": time_match.group(1) if time_match else "",
                        "pattern": desc,
                        "mitre": mitre,
                        "severity": severity,
                        "script_excerpt": script[:300],
                    })
    return findings


def parse_sysmon_wmi_persistence(filepath):
    if evtx is None:
        return {"error": "python-evtx 未安装"}
    findings = []
    with evtx.Evtx(filepath) as log:
        for record in log.records():
            xml = record.xml()
            event_id_match = re.search(r'<EventID[^>]*>(\d+)</EventID>', xml)
            if not event_id_match:
                continue
            event_id = int(event_id_match.group(1))
            if event_id not in WMI_PERSISTENCE_EVENTS:
                continue
            time_match = re.search(r'SystemTime="([^"]+)"', xml)
            name = re.search(r'<Data Name="Name">([^<]+)', xml)
            operation = re.search(r'<Data Name="Operation">([^<]+)', xml)
            consumer = re.search(r'<Data Name="Destination">([^<]+)', xml)
            user = re.search(r'<Data Name="User">([^<]+)', xml)

            findings.append({
                "event_id": event_id,
                "type": WMI_PERSISTENCE_EVENTS[event_id],
                "timestamp": time_match.group(1) if time_match else "",
                "name": name.group(1) if name else "",
                "operation": operation.group(1) if operation else "",
                "destination": consumer.group(1) if consumer else "",
                "user": user.group(1) if user else "",
                "severity": "CRITICAL",
                "mitre": "T1546.003",
            })
    return findings


def parse_sysmon_injection(filepath):
    if evtx is None:
        return {"error": "python-evtx 未安装"}
    findings = []
    with evtx.Evtx(filepath) as log:
        for record in log.records():
            xml = record.xml()
            if "<EventID>8</EventID>" not in xml:
                continue
            source = re.search(r'<Data Name="SourceImage">([^<]+)', xml)
            target = re.search(r'<Data Name="TargetImage">([^<]+)', xml)
            time_match = re.search(r'SystemTime="([^"]+)"', xml)

            findings.append({
                "event_id": 8,
                "timestamp": time_match.group(1) if time_match else "",
                "source_image": source.group(1) if source else "",
                "target_image": target.group(1) if target else "",
                "severity": "HIGH",
                "mitre": "T1055",
                "description": "检测到 CreateRemoteThread - 可能的反射式注入",
            })
    return findings


def main():
    parser = argparse.ArgumentParser(description="无文件攻击检测器")
    parser.add_argument("--ps-log", help="PowerShell EVTX 文件（事件 4104）")
    parser.add_argument("--sysmon-log", help="Sysmon EVTX 文件")
    parser.add_argument("--check-wmi", action="store_true", help="检查 WMI 持久化")
    parser.add_argument("--check-injection", action="store_true", help="检查注入")
    args = parser.parse_args()

    results = {"timestamp": datetime.utcnow().isoformat() + "Z", "findings": []}

    if args.ps_log:
        ps = parse_powershell_scriptblock(args.ps_log)
        if isinstance(ps, dict) and "error" in ps:
            results["error"] = ps["error"]
        else:
            results["findings"].extend(ps)

    if args.sysmon_log and args.check_wmi:
        wmi = parse_sysmon_wmi_persistence(args.sysmon_log)
        if not isinstance(wmi, dict):
            results["findings"].extend(wmi)

    if args.sysmon_log and args.check_injection:
        inj = parse_sysmon_injection(args.sysmon_log)
        if not isinstance(inj, dict):
            results["findings"].extend(inj)

    results["total_findings"] = len(results["findings"])
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

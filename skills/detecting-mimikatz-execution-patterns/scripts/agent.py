#!/usr/bin/env python3
"""Mimikatz 执行模式检测 agent。

通过分析进程创建日志、LSASS 访问模式和已知命令行签名，
检测 Mimikatz 及相关凭据窃取工具。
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

MIMIKATZ_CMDLINE_PATTERNS = [
    (r"sekurlsa::logonpasswords", "CRITICAL", "通过 sekurlsa 转储凭据"),
    (r"sekurlsa::wdigest", "CRITICAL", "提取 WDigest 凭据"),
    (r"sekurlsa::kerberos", "CRITICAL", "提取 Kerberos 票据"),
    (r"lsadump::dcsync", "CRITICAL", "DCSync 攻击"),
    (r"lsadump::sam", "CRITICAL", "转储 SAM 数据库"),
    (r"lsadump::lsa\s*/patch", "CRITICAL", "转储 LSA 机密"),
    (r"kerberos::golden", "CRITICAL", "创建黄金票据"),
    (r"kerberos::ptt", "HIGH", "票据传递"),
    (r"privilege::debug", "HIGH", "调试权限提升"),
    (r"token::elevate", "HIGH", "令牌提升"),
    (r"crypto::capi", "MEDIUM", "证书导出"),
    (r"dpapi::chrome", "HIGH", "提取 Chrome 凭据"),
    (r"vault::cred", "HIGH", "访问凭据保管库"),
    (r"misc::skeleton", "CRITICAL", "注入万能钥匙（Skeleton Key）"),
]

MIMIKATZ_BINARY_INDICATORS = [
    (r"mimikatz\.exe", "CRITICAL"),
    (r"mimi(32|64)\.exe", "CRITICAL"),
    (r"mimikittenz", "CRITICAL"),
    (r"sekurlsa\.dll", "CRITICAL"),
    (r"mimilib\.dll", "CRITICAL"),
    (r"mimidrv\.sys", "CRITICAL"),
    (r"kiwi_passwords", "CRITICAL"),
]

LSASS_DUMP_PATTERNS = [
    (r"rundll32.*comsvcs.*MiniDump", "CRITICAL", "通过 comsvcs.dll 转储 LSASS 内存"),
    (r"procdump.*-ma.*lsass", "HIGH", "通过 ProcDump 转储 LSASS"),
    (r"sqldumper.*lsass", "HIGH", "通过 SQLDumper 转储 LSASS"),
    (r"createdump.*lsass", "HIGH", "通过 .NET createdump 转储 LSASS"),
    (r"taskmgr.*lsass.*dump", "MEDIUM", "通过任务管理器转储 LSASS"),
    (r"Out-Minidump.*lsass", "CRITICAL", "PowerShell LSASS 内存转储"),
]


def scan_evtx(filepath):
    if evtx is None:
        return {"error": "python-evtx 未安装：pip install python-evtx"}
    findings = []
    with evtx.Evtx(filepath) as log:
        for record in log.records():
            xml = record.xml()
            event_id_match = re.search(r'<EventID[^>]*>(\d+)</EventID>', xml)
            if not event_id_match:
                continue
            event_id = int(event_id_match.group(1))
            if event_id not in (1, 4688, 10):
                continue

            cmdline = re.search(r'<Data Name="CommandLine">([^<]+)', xml)
            image = re.search(r'<Data Name="Image">([^<]+)', xml)
            new_proc = re.search(r'<Data Name="NewProcessName">([^<]+)', xml)
            time_match = re.search(r'SystemTime="([^"]+)"', xml)
            user = re.search(r'<Data Name="User">([^<]+)', xml)

            cmd = cmdline.group(1) if cmdline else ""
            proc = image.group(1) if image else (new_proc.group(1) if new_proc else "")

            for pattern, severity in MIMIKATZ_BINARY_INDICATORS:
                if re.search(pattern, proc, re.IGNORECASE):
                    findings.append({
                        "event_id": event_id,
                        "timestamp": time_match.group(1) if time_match else "",
                        "type": "mimikatz_binary",
                        "process": proc,
                        "severity": severity,
                        "mitre": "T1003.001",
                    })

            for pattern, severity, desc in MIMIKATZ_CMDLINE_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    findings.append({
                        "event_id": event_id,
                        "timestamp": time_match.group(1) if time_match else "",
                        "type": "mimikatz_command",
                        "command": cmd[:300],
                        "description": desc,
                        "severity": severity,
                        "mitre": "T1003",
                    })

            for pattern, severity, desc in LSASS_DUMP_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    findings.append({
                        "event_id": event_id,
                        "timestamp": time_match.group(1) if time_match else "",
                        "type": "lsass_dump",
                        "command": cmd[:300],
                        "description": desc,
                        "severity": severity,
                        "mitre": "T1003.001",
                    })

    return findings


def scan_text_log(filepath):
    findings = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for num, line in enumerate(f, 1):
            for pattern, severity, desc in MIMIKATZ_CMDLINE_PATTERNS + LSASS_DUMP_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        "line": num, "severity": severity,
                        "description": desc, "excerpt": line.strip()[:200],
                    })
    return findings


def main():
    parser = argparse.ArgumentParser(description="Mimikatz 执行模式检测器")
    parser.add_argument("--evtx-file", help="Sysmon 或 Security EVTX 文件")
    parser.add_argument("--text-log", help="要扫描的文本日志文件")
    args = parser.parse_args()

    results = {"timestamp": datetime.utcnow().isoformat() + "Z", "findings": []}

    if args.evtx_file:
        evtx_findings = scan_evtx(args.evtx_file)
        if isinstance(evtx_findings, dict):
            results.update(evtx_findings)
        else:
            results["findings"].extend(evtx_findings)

    if args.text_log:
        results["findings"].extend(scan_text_log(args.text_log))

    results["total_findings"] = len(results["findings"])
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

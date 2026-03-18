#!/usr/bin/env python3
"""
终端日志中 LOLBin 执行狩猎脚本
分析进程创建日志，通过命令行模式匹配检测
离地攻击（Living Off the Land）二进制的可疑使用行为。
"""

import json
import csv
import argparse
import datetime
import re
from pathlib import Path

LOLBIN_PATTERNS = {
    "certutil.exe": {
        "patterns": [
            (r"(?i)-urlcache", "download_cradle", "HIGH"),
            (r"(?i)-decode", "file_decode", "HIGH"),
            (r"(?i)-encode", "file_encode", "MEDIUM"),
            (r"(?i)-verifyctl", "download_alt", "HIGH"),
        ],
        "technique": "T1140",
    },
    "mshta.exe": {
        "patterns": [
            (r"(?i)https?://", "remote_hta", "CRITICAL"),
            (r"(?i)javascript:", "inline_script", "CRITICAL"),
            (r"(?i)vbscript:", "inline_vbs", "CRITICAL"),
        ],
        "technique": "T1218.005",
    },
    "rundll32.exe": {
        "patterns": [
            (r"(?i)\\(temp|appdata|users)\\", "unusual_dll_path", "HIGH"),
            (r"(?i)javascript:", "js_execution", "CRITICAL"),
            (r"(?i)shell32\.dll.*ShellExec_RunDLL", "shell_exec", "MEDIUM"),
        ],
        "technique": "T1218.011",
    },
    "regsvr32.exe": {
        "patterns": [
            (r"(?i)/s.*/n.*/u.*/i:", "squiblydoo", "CRITICAL"),
            (r"(?i)scrobj\.dll", "scriptlet_exec", "CRITICAL"),
            (r"(?i)https?://", "remote_registration", "CRITICAL"),
        ],
        "technique": "T1218.010",
    },
    "msbuild.exe": {
        "patterns": [
            (r"(?i)\\(temp|appdata|users|public)\\", "unusual_project", "HIGH"),
            (r"(?i)\.(csproj|vbproj|xml)$", "project_execution", "MEDIUM"),
        ],
        "technique": "T1127.001",
    },
    "bitsadmin.exe": {
        "patterns": [
            (r"(?i)/transfer", "bits_download", "HIGH"),
            (r"(?i)/create.*(/addfile|/setnotifycmdline)", "bits_persistence", "CRITICAL"),
        ],
        "technique": "T1197",
    },
    "cmstp.exe": {
        "patterns": [
            (r"(?i)/s.*/ni", "uac_bypass", "CRITICAL"),
            (r"(?i)\.inf", "inf_execution", "HIGH"),
        ],
        "technique": "T1218.003",
    },
    "wmic.exe": {
        "patterns": [
            (r"(?i)/format:", "xsl_execution", "HIGH"),
            (r"(?i)process\s+call\s+create", "remote_exec", "HIGH"),
        ],
        "technique": "T1047",
    },
}

SUSPICIOUS_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "onenote.exe", "w3wp.exe", "httpd.exe", "nginx.exe",
    "wmiprvse.exe", "svchost.exe",
}


def parse_events(input_path: str) -> list[dict]:
    """从 JSON 或 CSV 中解析进程创建事件。"""
    path = Path(input_path)
    events = []
    if path.suffix == ".json":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            events = data if isinstance(data, list) else data.get("events", [])
    elif path.suffix == ".csv":
        with open(path, "r", encoding="utf-8-sig") as f:
            events = [dict(row) for row in csv.DictReader(f)]
    return events


def analyze_lolbins(events: list[dict]) -> list[dict]:
    """检测可疑的 LOLBin 执行模式。"""
    findings = []
    for event in events:
        image = event.get("Image", event.get("FileName", event.get("image", "")))
        cmdline = event.get("CommandLine", event.get("ProcessCommandLine", event.get("command_line", "")))
        parent = event.get("ParentImage", event.get("InitiatingProcessFileName", event.get("parent_image", "")))
        user = event.get("User", event.get("AccountName", event.get("user", "")))
        computer = event.get("Computer", event.get("DeviceName", event.get("host", "")))
        timestamp = event.get("UtcTime", event.get("Timestamp", event.get("_time", "")))

        if not image or not cmdline:
            continue

        image_name = image.split("\\")[-1].lower()
        for lolbin, config in LOLBIN_PATTERNS.items():
            if image_name != lolbin.lower():
                continue
            for pattern, category, severity in config["patterns"]:
                if re.search(pattern, cmdline):
                    parent_name = parent.split("\\")[-1].lower() if parent else ""
                    suspicious_parent = parent_name in SUSPICIOUS_PARENTS
                    if suspicious_parent:
                        severity = "CRITICAL"

                    findings.append({
                        "timestamp": timestamp,
                        "computer": computer,
                        "user": user,
                        "lolbin": lolbin,
                        "image_path": image,
                        "command_line": cmdline,
                        "parent_process": parent,
                        "technique": config["technique"],
                        "category": category,
                        "severity": severity,
                        "suspicious_parent": suspicious_parent,
                    })
                    break

    return sorted(findings, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(x["severity"], 4))


def run_hunt(input_path: str, output_dir: str) -> None:
    """执行 LOLBin 狩猎分析。"""
    print(f"[*] LOLBin 执行狩猎 - {datetime.datetime.now().isoformat()}")
    events = parse_events(input_path)
    print(f"[*] 已加载 {len(events)} 条进程事件")

    findings = analyze_lolbins(events)
    print(f"[!] LOLBin 检测结果: {len(findings)} 条")

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    with open(output_path / "lolbin_findings.json", "w", encoding="utf-8") as f:
        json.dump({
            "hunt_id": f"TH-LOLBIN-{datetime.date.today().isoformat()}",
            "total_events": len(events),
            "findings_count": len(findings),
            "findings": findings,
        }, f, indent=2)

    with open(output_path / "lolbin_report.md", "w", encoding="utf-8") as f:
        f.write("# LOLBin 执行狩猎报告\n\n")
        f.write(f"**日期**: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**分析事件数**: {len(events)}\n")
        f.write(f"**发现数**: {len(findings)}\n\n")
        for finding in findings:
            f.write(f"## [{finding['severity']}] {finding['lolbin']} - {finding['category']}\n")
            f.write(f"- **主机**: {finding['computer']}\n")
            f.write(f"- **用户**: {finding['user']}\n")
            f.write(f"- **命令行**: `{finding['command_line']}`\n")
            f.write(f"- **父进程**: {finding['parent_process']}\n")
            f.write(f"- **技术**: {finding['technique']}\n\n")

    print(f"[+] 结果已写入 {output_dir}")


def main():
    parser = argparse.ArgumentParser(description="LOLBin 执行狩猎")
    parser.add_argument("--input", "-i", required=True, help="进程创建日志路径")
    parser.add_argument("--output", "-o", default="./lolbin_hunt_output", help="输出目录")
    args = parser.parse_args()
    run_hunt(args.input, args.output)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
LOLBin（离地攻击二进制）威胁狩猎自动化脚本
查询 Windows 事件日志和 Sysmon，检测可疑的 LOLBin 活动。
支持 Splunk API、Elastic API 以及本地 Windows 事件日志解析。
"""

import json
import csv
import argparse
import datetime
import re
import sys
from collections import defaultdict
from pathlib import Path

try:
    import xml.etree.ElementTree as ET
except ImportError:
    pass

# 已知 LOLBin 及其可疑参数模式
LOLBIN_SIGNATURES = {
    "certutil.exe": {
        "attack_id": "T1140",
        "suspicious_args": [
            r"-urlcache\s+-split\s+-f",
            r"-encode",
            r"-decode",
            r"-verifyctl",
            r"http[s]?://",
        ],
        "description": "证书工具被滥用于下载/编码",
    },
    "mshta.exe": {
        "attack_id": "T1218.005",
        "suspicious_args": [
            r"javascript:",
            r"vbscript:",
            r"http[s]?://",
            r"\.hta",
        ],
        "description": "HTML 应用宿主被用于脚本执行",
    },
    "rundll32.exe": {
        "attack_id": "T1218.011",
        "suspicious_args": [
            r"javascript:",
            r"shell32\.dll.*ShellExec_RunDLL",
            r"url\.dll.*FileProtocolHandler",
            r"advpack\.dll.*RegisterOCX",
            r"pcwutl\.dll.*LaunchApplication",
        ],
        "description": "DLL 加载器被滥用于代理执行",
    },
    "regsvr32.exe": {
        "attack_id": "T1218.010",
        "suspicious_args": [
            r"/s\s+/n\s+/u\s+/i:",
            r"scrobj\.dll",
            r"http[s]?://",
        ],
        "description": "COM 注册工具被用于 Squiblydoo 攻击",
    },
    "msiexec.exe": {
        "attack_id": "T1218.007",
        "suspicious_args": [
            r"/q.*http[s]?://",
            r"/quiet.*http[s]?://",
            r"/i\s+http[s]?://",
        ],
        "description": "Windows 安装程序被滥用于远程 MSI 执行",
    },
    "bitsadmin.exe": {
        "attack_id": "T1197",
        "suspicious_args": [
            r"/transfer",
            r"/create.*http[s]?://",
            r"/addfile.*http[s]?://",
            r"/SetNotifyCmdLine",
        ],
        "description": "BITS 服务被滥用于下载和持久化",
    },
    "cmstp.exe": {
        "attack_id": "T1218.003",
        "suspicious_args": [
            r"/s\s+/ns",
            r"\.inf",
            r"/au",
        ],
        "description": "连接管理器被用于 UAC 绕过和执行",
    },
    "wmic.exe": {
        "attack_id": "T1047",
        "suspicious_args": [
            r"process\s+call\s+create",
            r"/node:",
            r"os\s+get",
            r"format:",
            r"http[s]?://",
        ],
        "description": "WMI 命令行被用于远程执行",
    },
    "msbuild.exe": {
        "attack_id": "T1127.001",
        "suspicious_args": [
            r"\.xml",
            r"\.csproj",
            r"\.proj",
            r"inline.*task",
        ],
        "description": "构建工具被滥用于内联任务执行",
    },
    "installutil.exe": {
        "attack_id": "T1218.004",
        "suspicious_args": [
            r"/logfile=",
            r"/LogToConsole=false",
            r"/U",
        ],
        "description": ".NET 工具被用于托管代码执行",
    },
    "forfiles.exe": {
        "attack_id": "T1202",
        "suspicious_args": [
            r"/c\s+cmd",
            r"/c\s+powershell",
            r"/p\s+c:\\windows",
        ],
        "description": "间接命令执行工具",
    },
    "pcalua.exe": {
        "attack_id": "T1202",
        "suspicious_args": [
            r"-a\s+.*\.exe",
            r"-a\s+.*\.dll",
        ],
        "description": "程序兼容性助手被用于代理执行",
    },
}

# LOLBin 的可疑父进程
SUSPICIOUS_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "wmiprvse.exe", "w3wp.exe", "php-cgi.exe", "httpd.exe",
    "nginx.exe", "tomcat.exe", "sqlservr.exe", "python.exe",
    "wscript.exe", "cscript.exe",
}


def parse_sysmon_xml(xml_path: str) -> list[dict]:
    """解析导出的 Sysmon Event ID 1（进程创建）XML 日志。"""
    events = []
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

        for event in root.findall(".//ns:Event", ns):
            event_data = {}
            for data in event.findall(".//ns:Data", ns):
                name = data.get("Name", "")
                event_data[name] = data.text or ""
            if event_data.get("Image"):
                events.append(event_data)
    except ET.ParseError as e:
        print(f"[错误] XML 解析失败: {e}")
    except FileNotFoundError:
        print(f"[错误] 文件未找到: {xml_path}")
    return events


def parse_csv_logs(csv_path: str) -> list[dict]:
    """解析 CSV 格式导出的进程创建日志。"""
    events = []
    try:
        with open(csv_path, "r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for row in reader:
                events.append(dict(row))
    except FileNotFoundError:
        print(f"[错误] 文件未找到: {csv_path}")
    return events


def parse_json_logs(json_path: str) -> list[dict]:
    """解析 JSON 格式导出的进程创建日志。"""
    events = []
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                events = data
            elif isinstance(data, dict) and "events" in data:
                events = data["events"]
            elif isinstance(data, dict) and "hits" in data:
                events = [h.get("_source", h) for h in data["hits"].get("hits", [])]
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"[错误] JSON 解析失败: {e}")
    return events


def normalize_event(event: dict) -> dict:
    """跨不同日志格式对事件字段进行标准化。"""
    normalized = {}
    field_mappings = {
        "image": ["Image", "image", "process_name", "FileName", "process.executable"],
        "command_line": ["CommandLine", "command_line", "ProcessCommandLine", "process.command_line", "cmdline"],
        "parent_image": ["ParentImage", "parent_image", "InitiatingProcessFileName", "process.parent.executable"],
        "user": ["User", "user", "AccountName", "user.name", "SubjectUserName"],
        "timestamp": ["UtcTime", "timestamp", "Timestamp", "@timestamp", "TimeCreated"],
        "hostname": ["Computer", "hostname", "DeviceName", "host.name", "ComputerName"],
        "pid": ["ProcessId", "pid", "process_id", "process.pid"],
        "parent_pid": ["ParentProcessId", "parent_pid", "ppid", "process.parent.pid"],
    }
    for target_field, source_fields in field_mappings.items():
        for src in source_fields:
            if src in event and event[src]:
                normalized[target_field] = str(event[src])
                break
        if target_field not in normalized:
            normalized[target_field] = ""
    return normalized


def analyze_lolbin_event(event: dict) -> dict | None:
    """分析单个进程事件，检测 LOLBin 滥用指标。"""
    image = event.get("image", "").lower()
    command_line = event.get("command_line", "")
    parent_image = event.get("parent_image", "").lower()

    binary_name = image.split("\\")[-1].split("/")[-1] if image else ""

    if binary_name not in LOLBIN_SIGNATURES:
        return None

    sig = LOLBIN_SIGNATURES[binary_name]
    finding = {
        "binary": binary_name,
        "attack_id": sig["attack_id"],
        "description": sig["description"],
        "command_line": command_line,
        "parent_process": parent_image.split("\\")[-1].split("/")[-1] if parent_image else "unknown",
        "user": event.get("user", "unknown"),
        "hostname": event.get("hostname", "unknown"),
        "timestamp": event.get("timestamp", "unknown"),
        "risk_score": 0,
        "indicators": [],
    }

    # 检查可疑命令行参数
    for pattern in sig["suspicious_args"]:
        if re.search(pattern, command_line, re.IGNORECASE):
            finding["risk_score"] += 30
            finding["indicators"].append(f"可疑参数模式: {pattern}")

    # 检查可疑父进程
    parent_name = finding["parent_process"]
    if parent_name in SUSPICIOUS_PARENTS:
        finding["risk_score"] += 25
        finding["indicators"].append(f"可疑父进程: {parent_name}")

    # 检查命令行中的网络相关指标
    if re.search(r"http[s]?://", command_line, re.IGNORECASE):
        finding["risk_score"] += 20
        finding["indicators"].append("包含 URL - 可能为下载/C2 行为")

    # 检查编码内容
    if re.search(r"(base64|encode|decode|-enc\s)", command_line, re.IGNORECASE):
        finding["risk_score"] += 15
        finding["indicators"].append("包含编码/解码操作")

    # 检查是否从异常路径执行
    unusual_paths = [r"\\temp\\", r"\\tmp\\", r"\\appdata\\", r"\\programdata\\", r"\\public\\", r"\\downloads\\"]
    for path_pattern in unusual_paths:
        if re.search(path_pattern, command_line, re.IGNORECASE):
            finding["risk_score"] += 10
            finding["indicators"].append(f"引用了异常路径: {path_pattern}")

    # 仅在存在实际指标时返回
    if finding["indicators"]:
        finding["risk_level"] = (
            "CRITICAL" if finding["risk_score"] >= 60
            else "HIGH" if finding["risk_score"] >= 40
            else "MEDIUM" if finding["risk_score"] >= 20
            else "LOW"
        )
        return finding
    return None


def generate_splunk_queries() -> dict[str, str]:
    """生成用于 LOLBin 狩猎的 Splunk SPL 查询语句。"""
    queries = {}

    # LOLBin 通用网络活动
    queries["lolbin_network_activity"] = """index=sysmon EventCode=3
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|msiexec|bitsadmin|cmstp|wmic)\.exe$")
| stats count values(DestinationIp) as dest_ips values(DestinationPort) as dest_ports by Image Computer User
| where count > 0
| sort -count"""

    # Certutil 下载载体
    queries["certutil_download"] = """index=sysmon EventCode=1 Image="*\\certutil.exe"
| where match(CommandLine, "(?i)(urlcache|split|decode|encode|http)")
| table _time Computer User Image CommandLine ParentImage"""

    # Regsvr32 Squiblydoo
    queries["regsvr32_squiblydoo"] = """index=sysmon EventCode=1 Image="*\\regsvr32.exe"
| where match(CommandLine, "(?i)(scrobj|/i:http|/s /n /u)")
| table _time Computer User CommandLine ParentImage"""

    # Mshta 脚本执行
    queries["mshta_script_exec"] = """index=sysmon EventCode=1 Image="*\\mshta.exe"
| where match(CommandLine, "(?i)(javascript|vbscript|http)")
| table _time Computer User CommandLine ParentImage"""

    # 具有可疑父进程的 LOLBin
    queries["lolbin_suspicious_parent"] = """index=sysmon EventCode=1
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|bitsadmin)\.exe$")
| where match(ParentImage, "(?i)(winword|excel|powerpnt|outlook|wmiprvse|w3wp)\.exe$")
| table _time Computer User Image CommandLine ParentImage"""

    return queries


def generate_kql_queries() -> dict[str, str]:
    """生成用于 Microsoft Defender for Endpoint 的 KQL 查询语句。"""
    queries = {}

    queries["lolbin_suspicious_execution"] = """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("certutil.exe","mshta.exe","rundll32.exe","regsvr32.exe","bitsadmin.exe","cmstp.exe","msiexec.exe","wmic.exe")
| where ProcessCommandLine has_any ("http","ftp","urlcache","-decode","-encode","scrobj","javascript","vbscript","transfer","/i:")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc"""

    queries["lolbin_network_connections"] = """DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("certutil.exe","mshta.exe","rundll32.exe","regsvr32.exe","bitsadmin.exe")
| where RemoteIPType == "Public"
| summarize ConnectionCount=count(), RemoteIPs=make_set(RemoteIP) by InitiatingProcessFileName, DeviceName
| order by ConnectionCount desc"""

    queries["lolbin_from_office"] = """DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
| where FileName in~ ("certutil.exe","mshta.exe","rundll32.exe","regsvr32.exe","powershell.exe","cmd.exe","wscript.exe","cscript.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine"""

    return queries


def run_hunt(input_path: str, output_dir: str, log_format: str = "auto") -> None:
    """对提供的日志数据执行 LOLBin 威胁狩猎。"""
    print(f"[*] LOLBin 威胁狩猎启动 - {datetime.datetime.now().isoformat()}")
    print(f"[*] 输入: {input_path}")
    print(f"[*] 输出: {output_dir}")

    # 解析输入日志
    if log_format == "auto":
        if input_path.endswith(".xml"):
            log_format = "xml"
        elif input_path.endswith(".csv"):
            log_format = "csv"
        elif input_path.endswith(".json"):
            log_format = "json"
        else:
            print("[错误] 无法判断日志格式，请使用 --format 参数指定。")
            sys.exit(1)

    print(f"[*] 正在解析 {log_format} 格式日志...")
    if log_format == "xml":
        raw_events = parse_sysmon_xml(input_path)
    elif log_format == "csv":
        raw_events = parse_csv_logs(input_path)
    elif log_format == "json":
        raw_events = parse_json_logs(input_path)
    else:
        print(f"[错误] 不支持的格式: {log_format}")
        sys.exit(1)

    print(f"[*] 已解析 {len(raw_events)} 条事件")

    # 标准化与分析
    findings = []
    stats = defaultdict(int)

    for raw_event in raw_events:
        event = normalize_event(raw_event)
        result = analyze_lolbin_event(event)
        if result:
            findings.append(result)
            stats[result["binary"]] += 1
            stats[result["risk_level"]] += 1

    print(f"[*] 分析完成 - 发现 {len(findings)} 条可疑事件")

    # 输出结果
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # 写入发现结果 JSON
    findings_file = output_path / "lolbin_findings.json"
    with open(findings_file, "w", encoding="utf-8") as f:
        json.dump({
            "hunt_id": f"TH-LOLBIN-{datetime.date.today().isoformat()}",
            "timestamp": datetime.datetime.now().isoformat(),
            "total_events_analyzed": len(raw_events),
            "total_findings": len(findings),
            "statistics": dict(stats),
            "findings": findings,
        }, f, indent=2)
    print(f"[+] 发现结果已写入 {findings_file}")

    # 写入 CSV 摘要
    csv_file = output_path / "lolbin_findings.csv"
    if findings:
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=findings[0].keys())
            writer.writeheader()
            for finding in findings:
                row = dict(finding)
                row["indicators"] = "; ".join(row["indicators"])
                writer.writerow(row)
        print(f"[+] CSV 摘要已写入 {csv_file}")

    # 写入狩猎报告
    report_file = output_path / "hunt_report.md"
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(f"# LOLBin 威胁狩猎报告\n\n")
        f.write(f"**狩猎 ID**: TH-LOLBIN-{datetime.date.today().isoformat()}\n")
        f.write(f"**日期**: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**分析事件数**: {len(raw_events)}\n")
        f.write(f"**发现数**: {len(findings)}\n\n")
        f.write("## 统计信息\n\n")
        f.write("| 指标 | 数量 |\n|------|------|\n")
        for key, count in sorted(stats.items()):
            f.write(f"| {key} | {count} |\n")
        f.write("\n## 重要发现\n\n")
        for finding in sorted(findings, key=lambda x: x["risk_score"], reverse=True)[:20]:
            f.write(f"### [{finding['risk_level']}] {finding['binary']} - {finding['attack_id']}\n")
            f.write(f"- **主机**: {finding['hostname']}\n")
            f.write(f"- **用户**: {finding['user']}\n")
            f.write(f"- **父进程**: {finding['parent_process']}\n")
            f.write(f"- **命令行**: `{finding['command_line'][:200]}`\n")
            f.write(f"- **指标**: {', '.join(finding['indicators'])}\n\n")
    print(f"[+] 狩猎报告已写入 {report_file}")

    # 打印摘要
    print("\n" + "=" * 60)
    print("狩猎摘要")
    print("=" * 60)
    print(f"分析事件总数: {len(raw_events)}")
    print(f"可疑发现数:   {len(findings)}")
    print(f"  CRITICAL: {stats.get('CRITICAL', 0)}")
    print(f"  HIGH:     {stats.get('HIGH', 0)}")
    print(f"  MEDIUM:   {stats.get('MEDIUM', 0)}")
    print(f"  LOW:      {stats.get('LOW', 0)}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="LOLBin 威胁狩猎 - 检测离地攻击（Living-off-the-Land）二进制滥用行为"
    )
    subparsers = parser.add_subparsers(dest="command", help="可用命令")

    # hunt 命令
    hunt_parser = subparsers.add_parser("hunt", help="对日志数据执行 LOLBin 狩猎")
    hunt_parser.add_argument("--input", "-i", required=True, help="日志文件路径（XML、CSV、JSON）")
    hunt_parser.add_argument("--output", "-o", default="./hunt_output", help="输出目录")
    hunt_parser.add_argument("--format", "-f", default="auto", choices=["auto", "xml", "csv", "json"])

    # queries 命令
    queries_parser = subparsers.add_parser("queries", help="生成狩猎查询语句")
    queries_parser.add_argument("--platform", "-p", choices=["splunk", "kql", "all"], default="all")
    queries_parser.add_argument("--output", "-o", help="查询语句输出文件")

    # signatures 命令
    subparsers.add_parser("signatures", help="列出 LOLBin 特征与指标")

    args = parser.parse_args()

    if args.command == "hunt":
        run_hunt(args.input, args.output, args.format)
    elif args.command == "queries":
        if args.platform in ("splunk", "all"):
            print("\n=== SPLUNK SPL 查询语句 ===\n")
            for name, query in generate_splunk_queries().items():
                print(f"--- {name} ---")
                print(query)
                print()
        if args.platform in ("kql", "all"):
            print("\n=== KQL 查询语句（Microsoft Defender）===\n")
            for name, query in generate_kql_queries().items():
                print(f"--- {name} ---")
                print(query)
                print()
    elif args.command == "signatures":
        print("\n=== LOLBin 特征 ===\n")
        print(f"{'二进制文件':<20} {'ATT&CK ID':<15} {'描述'}")
        print("-" * 80)
        for binary, sig in LOLBIN_SIGNATURES.items():
            print(f"{binary:<20} {sig['attack_id']:<15} {sig['description']}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

"""
Timesketch 时间线构建脚本
自动化创建、导入和分析 Timesketch 中的取证时间线（Forensic Timeline）。
"""

import json
import csv
import os
import subprocess
from datetime import datetime, timedelta
from pathlib import Path


class TimesketchTimelineBuilder:
    """使用 Timesketch 构建和管理取证时间线。"""

    PLASO_PARSER_SETS = {
        "quick_triage": "winevtx,prefetch,chrome_history,firefox_history",
        "windows_full": "winevtx,prefetch,amcache,shimcache,userassist,mft,winreg,recycler,lnk",
        "linux_full": "syslog,utmp,bash_history,cron,dpkg,selinux",
        "network_focused": "winevtx,syslog",
        "cloud_focused": "jsonl",
    }

    SIGMA_CATEGORIES = {
        "lateral_movement": [
            "event_identifier:4624 AND LogonType:3",
            "event_identifier:4624 AND LogonType:10",
            "event_identifier:5140",
        ],
        "privilege_escalation": [
            "event_identifier:4672",
            "event_identifier:4728",
            "event_identifier:4732",
        ],
        "execution": [
            "event_identifier:4688",
            "event_identifier:4104",
            "data_type:windows:prefetch:execution",
        ],
        "persistence": [
            "event_identifier:7045",
            "event_identifier:4698",
            "data_type:windows:registry:key_value",
        ],
        "credential_access": [
            "event_identifier:4768",
            "event_identifier:4769",
            "event_identifier:4776",
        ],
    }

    def __init__(self, timesketch_url=None, output_dir="timeline_output"):
        self.timesketch_url = timesketch_url or "https://localhost"
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timelines = []
        self.events = []

    def process_evidence_with_plaso(self, evidence_path, output_plaso, parser_set="quick_triage"):
        """运行 log2timeline（Plaso）将证据处理为时间线格式。"""
        parsers = self.PLASO_PARSER_SETS.get(parser_set, parser_set)

        cmd = [
            "log2timeline.py",
            "--parsers", parsers,
            "--storage-file", str(output_plaso),
            str(evidence_path),
        ]

        print(f"[*] 正在运行 Plaso，解析器：{parsers}")
        print(f"[*] 证据路径：{evidence_path}")
        print(f"[*] 输出路径：{output_plaso}")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            if result.returncode == 0:
                print("[+] Plaso 处理成功完成")
                return True
            else:
                print(f"[!] Plaso 错误：{result.stderr[:500]}")
                return False
        except FileNotFoundError:
            print("[!] 未找到 log2timeline.py。安装 Plaso：pip install plaso")
            return False
        except subprocess.TimeoutExpired:
            print("[!] Plaso 处理超时（超过 1 小时）")
            return False

    def convert_evtx_to_csv(self, evtx_dir, output_csv):
        """将 Windows 事件日志转换为 CSV 格式，直接导入 Timesketch。"""
        events = []

        for evtx_file in Path(evtx_dir).glob("*.evtx"):
            print(f"[*] 正在处理：{evtx_file.name}")
            # 实际使用时需依赖 python-evtx 库
            # 此处为 EVTX 解析逻辑的占位符

        # 按 Timesketch 格式写入 CSV
        fieldnames = ["message", "datetime", "timestamp_desc", "source_short", "hostname", "tag"]

        with open(output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for event in events:
                writer.writerow(event)

        print(f"[+] 已写入 {len(events)} 条事件至 {output_csv}")
        return output_csv

    def create_csv_timeline_from_logs(self, log_entries, timeline_name):
        """从结构化日志条目创建 Timesketch 兼容的 CSV 时间线。"""
        output_file = self.output_dir / f"{timeline_name}.csv"

        fieldnames = [
            "message", "datetime", "timestamp_desc",
            "source_short", "hostname", "tag",
        ]

        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for entry in log_entries:
                row = {
                    "message": entry.get("message", ""),
                    "datetime": entry.get("datetime", ""),
                    "timestamp_desc": entry.get("timestamp_desc", "Event Recorded"),
                    "source_short": entry.get("source", ""),
                    "hostname": entry.get("hostname", ""),
                    "tag": entry.get("tag", ""),
                }
                writer.writerow(row)

        print(f"[+] 已创建时间线 CSV：{output_file}（{len(log_entries)} 条事件）")
        self.timelines.append({"name": timeline_name, "file": str(output_file)})
        return str(output_file)

    def create_jsonl_timeline(self, events, timeline_name):
        """创建 Timesketch 兼容的 JSONL 时间线。"""
        output_file = self.output_dir / f"{timeline_name}.jsonl"

        with open(output_file, "w", encoding="utf-8") as f:
            for event in events:
                jsonl_event = {
                    "message": event.get("message", ""),
                    "datetime": event.get("datetime", ""),
                    "timestamp_desc": event.get("timestamp_desc", "Event Recorded"),
                    "source_short": event.get("source", ""),
                    "hostname": event.get("hostname", ""),
                }
                # 包含任何额外字段
                for key, value in event.items():
                    if key not in jsonl_event:
                        jsonl_event[key] = value

                f.write(json.dumps(jsonl_event) + "\n")

        print(f"[+] 已创建 JSONL 时间线：{output_file}（{len(events)} 条事件）")
        self.timelines.append({"name": timeline_name, "file": str(output_file)})
        return str(output_file)

    def import_to_timesketch(self, sketch_name, timeline_file, timeline_name):
        """使用 CLI 导入工具将时间线文件导入 Timesketch。"""
        cmd = [
            "timesketch_importer",
            "-s", sketch_name,
            "-t", timeline_name,
            str(timeline_file),
        ]

        print(f"[*] 正在将 {timeline_name} 导入草图（Sketch）'{sketch_name}'")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            if result.returncode == 0:
                print(f"[+] 成功导入 {timeline_name}")
                return True
            else:
                print(f"[!] 导入错误：{result.stderr[:500]}")
                return False
        except FileNotFoundError:
            print("[!] 未找到 timesketch_importer。安装：pip install timesketch-import-client")
            return False

    def generate_search_queries(self, iocs=None):
        """生成用于常见调查模式的 Timesketch 搜索查询。"""
        queries = {}

        # 标准调查查询
        queries["lateral_movement"] = {
            "query": 'event_identifier:4624 AND xml_string:"LogonType\\">3"',
            "description": "表明横向移动（Lateral Movement）的网络登录",
        }
        queries["rdp_sessions"] = {
            "query": 'event_identifier:4624 AND xml_string:"LogonType\\">10"',
            "description": "RDP 登录会话",
        }
        queries["powershell_execution"] = {
            "query": "event_identifier:4104 OR event_identifier:4103",
            "description": "PowerShell 脚本块日志事件",
        }
        queries["process_creation"] = {
            "query": "event_identifier:4688",
            "description": "新进程创建事件",
        }
        queries["service_installation"] = {
            "query": "event_identifier:7045",
            "description": "新服务安装",
        }
        queries["scheduled_tasks"] = {
            "query": "event_identifier:4698 OR event_identifier:4702",
            "description": "计划任务的创建与修改",
        }
        queries["privilege_escalation"] = {
            "query": "event_identifier:4672",
            "description": "新登录分配了特殊权限",
        }
        queries["account_changes"] = {
            "query": "event_identifier:4720 OR event_identifier:4722 OR event_identifier:4738",
            "description": "用户账户的创建与修改",
        }
        queries["group_membership"] = {
            "query": "event_identifier:4728 OR event_identifier:4732 OR event_identifier:4756",
            "description": "安全组成员关系变更",
        }
        queries["file_access"] = {
            "query": 'data_type:"fs:stat"',
            "description": "文件系统活动",
        }

        # IOC 专项查询
        if iocs:
            for ioc_type, values in iocs.items():
                for value in values:
                    key = f"ioc_{ioc_type}_{value[:20]}"
                    queries[key] = {
                        "query": f'"{value}"',
                        "description": f"IOC 搜索：{ioc_type} = {value}",
                    }

        # 保存查询
        query_file = self.output_dir / "investigation_queries.json"
        with open(query_file, "w") as f:
            json.dump(queries, f, indent=2)

        print(f"[+] 已生成 {len(queries)} 条搜索查询 -> {query_file}")
        return queries

    def build_attack_narrative(self, findings):
        """根据调查发现构建结构化的攻击叙述。"""
        narrative = {
            "title": "攻击时间线叙述",
            "generated": datetime.utcnow().isoformat(),
            "phases": [],
        }

        attack_phases = [
            "Initial Access",
            "Execution",
            "Persistence",
            "Privilege Escalation",
            "Defense Evasion",
            "Credential Access",
            "Discovery",
            "Lateral Movement",
            "Collection",
            "Exfiltration",
            "Impact",
        ]

        for phase in attack_phases:
            phase_findings = [f for f in findings if f.get("mitre_tactic") == phase]
            if phase_findings:
                narrative["phases"].append({
                    "tactic": phase,
                    "events": sorted(phase_findings, key=lambda x: x.get("datetime", "")),
                })

        narrative_file = self.output_dir / "attack_narrative.json"
        with open(narrative_file, "w") as f:
            json.dump(narrative, f, indent=2, default=str)

        print(f"[+] 攻击叙述已保存至 {narrative_file}")
        return narrative

    def generate_timeline_report(self):
        """生成所有时间线与分析的汇总报告。"""
        report = {
            "report_title": "取证时间线分析报告",
            "generated": datetime.utcnow().isoformat(),
            "timelines_processed": len(self.timelines),
            "timelines": self.timelines,
            "total_events": len(self.events),
            "analysis_queries": str(self.output_dir / "investigation_queries.json"),
        }

        report_file = self.output_dir / "timeline_report.json"
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)

        print(f"\n[+] 时间线报告已保存至 {report_file}")
        return report


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Timesketch 时间线构建器 - 取证时间线创建工具"
    )
    parser.add_argument(
        "--evidence", "-e",
        help="证据目录或磁盘镜像路径",
    )
    parser.add_argument(
        "--parsers", "-p",
        default="quick_triage",
        choices=["quick_triage", "windows_full", "linux_full", "network_focused"],
        help="Plaso 解析器集合",
    )
    parser.add_argument(
        "--sketch", "-s",
        default="Investigation",
        help="Timesketch 草图名称",
    )
    parser.add_argument(
        "--output", "-o",
        default="timeline_output",
        help="输出目录",
    )
    parser.add_argument(
        "--iocs",
        help="包含待搜索 IOC 的 JSON 文件",
    )

    args = parser.parse_args()

    builder = TimesketchTimelineBuilder(output_dir=args.output)

    if args.evidence:
        plaso_output = Path(args.output) / "evidence.plaso"
        builder.process_evidence_with_plaso(args.evidence, plaso_output, args.parsers)

    iocs = None
    if args.iocs:
        with open(args.iocs) as f:
            iocs = json.load(f)

    builder.generate_search_queries(iocs=iocs)
    builder.generate_timeline_report()


if __name__ == "__main__":
    main()

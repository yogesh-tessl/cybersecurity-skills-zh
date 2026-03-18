"""
Velociraptor 事件响应（IR）采集自动化脚本
通过 Velociraptor API 管理制品采集、Hunt 创建和结果分析。
"""

import json
import os
import csv
import hashlib
from datetime import datetime
from pathlib import Path
from collections import defaultdict


class VelociraptorCollector:
    """管理用于事件响应（Incident Response）的 Velociraptor 制品采集。"""

    TRIAGE_ARTIFACTS_WINDOWS = [
        "Windows.EventLogs.EvtxHunter",
        "Windows.Forensics.Prefetch",
        "Windows.Registry.AppCompatCache",
        "Windows.Forensics.Amcache",
        "Windows.Forensics.UserAssist",
        "Windows.System.TaskScheduler",
        "Windows.System.Pslist",
        "Windows.Network.Netstat",
        "Windows.Network.DNSCache",
        "Windows.Forensics.PowerShellHistory",
        "Windows.System.Services",
        "Windows.System.StartupItems",
        "Windows.Persistence.PermanentWMIEvents",
    ]

    TRIAGE_ARTIFACTS_LINUX = [
        "Linux.Sys.AuthLogs",
        "Linux.Forensics.BashHistory",
        "Linux.Sys.Crontab",
        "Linux.Sys.Pslist",
        "Linux.Network.Netstat",
        "Linux.Ssh.AuthorizedKeys",
        "Linux.Services",
    ]

    def __init__(self, server_url=None, api_key=None, output_dir="velociraptor_results"):
        self.server_url = server_url or "https://localhost:8001"
        self.api_key = api_key
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.collection_manifest = []

    def generate_vql_triage_pack(self, target_os="windows", output_file=None):
        """生成用于分诊（Triage）的 VQL 制品采集包。"""
        artifacts = (
            self.TRIAGE_ARTIFACTS_WINDOWS
            if target_os == "windows"
            else self.TRIAGE_ARTIFACTS_LINUX
        )

        vql_queries = []
        for artifact in artifacts:
            vql_queries.append({
                "artifact": artifact,
                "vql": f"SELECT * FROM Artifact.{artifact}()",
                "description": f"采集 {artifact.split('.')[-1]} 制品",
            })

        pack = {
            "name": f"IR 分诊包 - {target_os.title()}",
            "version": "1.0",
            "generated": datetime.utcnow().isoformat(),
            "target_os": target_os,
            "artifacts": vql_queries,
        }

        if output_file is None:
            output_file = self.output_dir / f"triage_pack_{target_os}.json"

        with open(output_file, "w") as f:
            json.dump(pack, f, indent=2)

        print(f"[+] 已生成 {target_os} 分诊包: {output_file}")
        print(f"    制品数量: {len(vql_queries)}")
        return pack

    def generate_hunt_config(self, hunt_name, description, artifacts, parameters=None,
                              include_labels=None, exclude_labels=None):
        """生成全企业采集的 Hunt 配置。"""
        hunt_config = {
            "hunt_name": hunt_name,
            "description": description,
            "created": datetime.utcnow().isoformat(),
            "artifacts": artifacts,
            "parameters": parameters or {},
            "targeting": {
                "include_labels": include_labels or [],
                "exclude_labels": exclude_labels or [],
            },
            "resource_limits": {
                "cpu_limit": 50,
                "iops_limit": 100,
                "timeout_seconds": 600,
                "max_rows": 100000,
                "max_upload_bytes": 104857600,
            },
        }

        config_file = self.output_dir / f"hunt_{hunt_name.replace(' ', '_')}.json"
        with open(config_file, "w") as f:
            json.dump(hunt_config, f, indent=2)

        print(f"[+] 已生成 Hunt 配置: {config_file}")
        return hunt_config

    def generate_ioc_hunt(self, iocs, hunt_name="IOC Hunt"):
        """生成基于 VQL 的 IOC（失陷指标）狩猎查询。"""
        vql_queries = []

        if "hashes" in iocs:
            hash_list = "|".join(iocs["hashes"])
            vql_queries.append({
                "name": "哈希狩猎",
                "vql": f"""SELECT * FROM Artifact.Generic.Detection.HashHunter(
                    Hashes='{hash_list}'
                )""",
            })

        if "ips" in iocs:
            ip_regex = "|".join(ip.replace(".", "\\.") for ip in iocs["ips"])
            vql_queries.append({
                "name": "网络连接狩猎",
                "vql": f"""SELECT * FROM Artifact.Windows.Network.Netstat()
                    WHERE RemoteAddr =~ '{ip_regex}'""",
            })

        if "domains" in iocs:
            domain_regex = "|".join(d.replace(".", "\\.") for d in iocs["domains"])
            vql_queries.append({
                "name": "DNS 缓存狩猎",
                "vql": f"""SELECT * FROM Artifact.Windows.Network.DNSCache()
                    WHERE Name =~ '{domain_regex}'""",
            })

        if "filenames" in iocs:
            file_regex = "|".join(iocs["filenames"])
            vql_queries.append({
                "name": "文件狩猎",
                "vql": f"""SELECT * FROM Artifact.Windows.NTFS.MFT(
                    FileRegex='{file_regex}'
                )""",
            })

        if "yara_rules" in iocs:
            for rule_name, rule_content in iocs["yara_rules"].items():
                vql_queries.append({
                    "name": f"YARA 狩猎 - {rule_name}",
                    "vql": f"""SELECT * FROM Artifact.Windows.Detection.Yara.Process(
                        YaraRule='{rule_content}'
                    )""",
                })

        hunt_file = self.output_dir / f"ioc_hunt_{hunt_name.replace(' ', '_')}.json"
        with open(hunt_file, "w") as f:
            json.dump({"name": hunt_name, "queries": vql_queries}, f, indent=2)

        print(f"[+] 已生成包含 {len(vql_queries)} 个查询的 IOC Hunt: {hunt_file}")
        return vql_queries

    def generate_collection_checklist(self, case_id, target_hosts):
        """为 IR 案例生成采集检查清单。"""
        checklist = {
            "case_id": case_id,
            "generated": datetime.utcnow().isoformat(),
            "targets": [],
        }

        for host in target_hosts:
            target = {
                "hostname": host,
                "collections": [
                    {"artifact": "易失性数据", "status": "待处理", "items": [
                        "运行中的进程", "网络连接", "DNS 缓存",
                        "已登录用户", "打开的文件",
                    ]},
                    {"artifact": "事件日志", "status": "待处理", "items": [
                        "Security.evtx", "System.evtx", "Application.evtx",
                        "PowerShell/Operational.evtx", "Sysmon/Operational.evtx",
                    ]},
                    {"artifact": "执行证据", "status": "待处理", "items": [
                        "Prefetch 文件", "Amcache.hve", "Shimcache",
                        "UserAssist", "BAM/DAM",
                    ]},
                    {"artifact": "持久化机制", "status": "待处理", "items": [
                        "计划任务", "服务", "注册表 Run 键",
                        "WMI 订阅", "启动项",
                    ]},
                    {"artifact": "文件系统", "status": "待处理", "items": [
                        "MFT 条目", "USN 日志", "回收站",
                        "最近文件", "下载文件夹",
                    ]},
                    {"artifact": "用户活动", "status": "待处理", "items": [
                        "浏览器历史", "PowerShell 历史", "RDP 缓存",
                        "最近文档", "跳转列表",
                    ]},
                ],
            }
            checklist["targets"].append(target)

        checklist_file = self.output_dir / f"collection_checklist_{case_id}.json"
        with open(checklist_file, "w") as f:
            json.dump(checklist, f, indent=2)

        print(f"[+] 已为 {len(target_hosts)} 台主机生成采集检查清单: {checklist_file}")
        return checklist

    def analyze_collection_results(self, results_dir):
        """分析采集的 Velociraptor 结果，查找可疑指标。"""
        results_path = Path(results_dir)
        findings = []

        for json_file in results_path.glob("**/*.json"):
            try:
                with open(json_file) as f:
                    data = json.load(f)
                if isinstance(data, list):
                    for item in data:
                        finding = self._check_for_indicators(item, str(json_file))
                        if finding:
                            findings.append(finding)
            except (json.JSONDecodeError, KeyError):
                continue

        findings_file = self.output_dir / "analysis_findings.json"
        with open(findings_file, "w") as f:
            json.dump(findings, f, indent=2, default=str)

        print(f"[+] 分析完成: {len(findings)} 个发现 -> {findings_file}")
        return findings

    def _check_for_indicators(self, item, source_file):
        """检查单个结果项是否存在可疑指标。"""
        suspicious_processes = [
            "mimikatz", "rubeus", "lazagne", "sharphound", "bloodhound",
            "cobaltstrike", "beacon", "psexec", "wmiexec", "smbexec",
        ]
        suspicious_commands = [
            "invoke-mimikatz", "invoke-expression", "downloadstring",
            "net user /add", "net localgroup administrators",
            "reg save hklm\\sam", "reg save hklm\\system",
            "ntdsutil", "vssadmin create shadow",
        ]

        name = str(item.get("Name", "") or item.get("CommandLine", "")).lower()

        for proc in suspicious_processes:
            if proc in name:
                return {
                    "severity": "CRITICAL",
                    "indicator": f"可疑进程: {proc}",
                    "detail": item,
                    "source": source_file,
                }

        for cmd in suspicious_commands:
            if cmd in name:
                return {
                    "severity": "HIGH",
                    "indicator": f"可疑命令: {cmd}",
                    "detail": item,
                    "source": source_file,
                }

        return None

    def generate_report(self):
        """生成采集汇总报告。"""
        report = {
            "title": "Velociraptor IR 采集报告",
            "generated": datetime.utcnow().isoformat(),
            "collections": self.collection_manifest,
            "output_directory": str(self.output_dir),
        }

        report_file = self.output_dir / "collection_report.json"
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)

        print(f"[+] 采集报告: {report_file}")
        return report


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Velociraptor IR 采集管理器")
    parser.add_argument("--action", choices=[
        "triage-pack", "hunt-config", "ioc-hunt", "checklist", "analyze",
    ], required=True)
    parser.add_argument("--os", default="windows", choices=["windows", "linux"])
    parser.add_argument("--case-id", default="IR-2025-001")
    parser.add_argument("--hosts", nargs="+", help="目标主机名")
    parser.add_argument("--iocs", help="包含 IOC 的 JSON 文件")
    parser.add_argument("--results-dir", help="包含采集结果的目录")
    parser.add_argument("-o", "--output", default="velociraptor_results")

    args = parser.parse_args()
    collector = VelociraptorCollector(output_dir=args.output)

    if args.action == "triage-pack":
        collector.generate_vql_triage_pack(target_os=args.os)
    elif args.action == "hunt-config":
        collector.generate_hunt_config("IR Hunt", "事件响应 Hunt",
                                        collector.TRIAGE_ARTIFACTS_WINDOWS)
    elif args.action == "ioc-hunt":
        if args.iocs:
            with open(args.iocs) as f:
                iocs = json.load(f)
            collector.generate_ioc_hunt(iocs)
    elif args.action == "checklist":
        hosts = args.hosts or ["WKS001", "SRV001", "DC01"]
        collector.generate_collection_checklist(args.case_id, hosts)
    elif args.action == "analyze":
        if args.results_dir:
            collector.analyze_collection_results(args.results_dir)


if __name__ == "__main__":
    main()

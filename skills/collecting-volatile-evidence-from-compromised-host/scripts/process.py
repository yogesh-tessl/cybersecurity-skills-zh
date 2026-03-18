#!/usr/bin/env python3
"""
易失性证据采集脚本

按照 RFC 3227 易失性顺序从在线系统采集易失性取证证据。
从外部介质运行。

采集内容：
- 网络连接和状态
- 带命令行的运行进程
- 已登录用户和会话
- 系统配置和状态
- DNS 缓存、ARP 表、路由表
- 对所有证据文件进行哈希计算

依赖：
    pip install psutil
"""

import argparse
import csv
import hashlib
import json
import logging
import os
import platform
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
except ImportError:
    print("请安装 psutil：pip install psutil")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("volatile_evidence")


class EvidenceCollector:
    """从在线系统采集易失性证据。"""

    def __init__(self, output_dir: str, case_id: str):
        self.case_id = case_id
        self.hostname = socket.gethostname()
        self.timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self.output_dir = os.path.join(output_dir, f"{self.hostname}_{self.timestamp}")
        os.makedirs(self.output_dir, exist_ok=True)
        self.evidence_manifest = []
        self.collection_log = []

        # 启动采集日志
        self._log_action("采集已启动", f"案件：{case_id}，主机：{self.hostname}")
        self._log_action("系统时间", datetime.now(timezone.utc).isoformat())
        self._log_action("平台", f"{platform.system()} {platform.release()}")
        self._log_action("采集人员", os.getenv("USERNAME", os.getenv("USER", "unknown")))

    def _log_action(self, action: str, details: str):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "details": details,
        }
        self.collection_log.append(entry)
        logger.info(f"{action}: {details}")

    def _save_evidence(self, filename: str, content: str, category: str):
        filepath = os.path.join(self.output_dir, filename)
        with open(filepath, "w", encoding="utf-8", errors="replace") as f:
            f.write(content)
        file_hash = self._hash_file(filepath)
        self.evidence_manifest.append({
            "filename": filename,
            "category": category,
            "sha256": file_hash,
            "size_bytes": os.path.getsize(filepath),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        })
        self._log_action(f"已采集证据：{filename}", f"SHA256：{file_hash}")
        return filepath

    def _save_evidence_csv(self, filename: str, data: list, category: str):
        if not data:
            self._log_action(f"{filename} 无数据", "结果集为空")
            return None
        filepath = os.path.join(self.output_dir, filename)
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
        file_hash = self._hash_file(filepath)
        self.evidence_manifest.append({
            "filename": filename,
            "category": category,
            "sha256": file_hash,
            "size_bytes": os.path.getsize(filepath),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        })
        self._log_action(f"已采集证据：{filename}", f"SHA256：{file_hash}，行数：{len(data)}")
        return filepath

    @staticmethod
    def _hash_file(filepath: str) -> str:
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def collect_network_connections(self):
        """采集带进程信息的活动网络连接。"""
        self._log_action("采集中", "网络连接")
        connections = []
        for conn in psutil.net_connections(kind="all"):
            try:
                proc_name = psutil.Process(conn.pid).name() if conn.pid else "N/A"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "N/A"
            connections.append({
                "fd": conn.fd,
                "family": str(conn.family),
                "type": str(conn.type),
                "local_address": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                "status": conn.status,
                "pid": conn.pid or "",
                "process_name": proc_name,
            })
        self._save_evidence_csv("network_connections.csv", connections, "network")

        # 同时保存文本格式
        text_output = f"网络连接 - {datetime.now(timezone.utc).isoformat()}\n"
        text_output += f"{'='*80}\n"
        text_output += f"连接总数：{len(connections)}\n\n"
        for conn in connections:
            text_output += f"PID:{conn['pid']} ({conn['process_name']}) "
            text_output += f"{conn['local_address']} -> {conn['remote_address']} "
            text_output += f"[{conn['status']}]\n"
        self._save_evidence("network_connections.txt", text_output, "network")
        return connections

    def collect_arp_table(self):
        """采集 ARP 缓存。"""
        self._log_action("采集中", "ARP 表")
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
            else:
                result = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=10)
            self._save_evidence("arp_cache.txt", result.stdout, "network")
        except Exception as e:
            self._log_action("ARP 采集失败", str(e))

    def collect_routing_table(self):
        """采集路由表。"""
        self._log_action("采集中", "路由表")
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["route", "print"], capture_output=True, text=True, timeout=10)
            else:
                result = subprocess.run(["ip", "route", "show"], capture_output=True, text=True, timeout=10)
            self._save_evidence("routing_table.txt", result.stdout, "network")
        except Exception as e:
            self._log_action("路由表采集失败", str(e))

    def collect_dns_cache(self):
        """采集 DNS 解析器缓存。"""
        self._log_action("采集中", "DNS 缓存")
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, text=True, timeout=30)
                if result.stdout:
                    self._save_evidence("dns_cache.txt", result.stdout, "network")
            else:
                # Linux - 尝试 systemd-resolved
                result = subprocess.run(
                    ["systemd-resolve", "--statistics"],
                    capture_output=True, text=True, timeout=10,
                )
                if result.stdout:
                    self._save_evidence("dns_stats.txt", result.stdout, "network")
        except Exception as e:
            self._log_action("DNS 缓存采集失败", str(e))

    def collect_running_processes(self):
        """采集所有运行进程的详细信息。"""
        self._log_action("采集中", "运行进程")
        processes = []
        for proc in psutil.process_iter(
            ["pid", "ppid", "name", "username", "cmdline", "exe",
             "create_time", "status", "cpu_percent", "memory_percent",
             "num_threads", "connections"]
        ):
            try:
                info = proc.info
                cmdline = " ".join(info["cmdline"]) if info["cmdline"] else ""
                create_time = datetime.fromtimestamp(info["create_time"]).isoformat() if info["create_time"] else ""
                num_conns = len(info["connections"]) if info["connections"] else 0
                processes.append({
                    "pid": info["pid"],
                    "ppid": info["ppid"],
                    "name": info["name"],
                    "username": info["username"] or "",
                    "command_line": cmdline[:500],
                    "executable": info["exe"] or "",
                    "create_time": create_time,
                    "status": info["status"],
                    "cpu_percent": info["cpu_percent"],
                    "memory_percent": round(info["memory_percent"] or 0, 2),
                    "threads": info["num_threads"],
                    "network_connections": num_conns,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self._save_evidence_csv("running_processes.csv", processes, "processes")

        # 进程树文本格式
        tree_output = f"进程树 - {datetime.now(timezone.utc).isoformat()}\n{'='*80}\n"
        tree_output += f"进程总数：{len(processes)}\n\n"
        for p in sorted(processes, key=lambda x: x["pid"]):
            tree_output += f"PID:{p['pid']} PPID:{p['ppid']} User:{p['username']} "
            tree_output += f"{p['name']} [{p['status']}]\n"
            if p["command_line"]:
                tree_output += f"  CMD: {p['command_line']}\n"
        self._save_evidence("process_tree.txt", tree_output, "processes")
        return processes

    def collect_open_files(self):
        """采集所有进程的打开文件句柄。"""
        self._log_action("采集中", "打开的文件句柄")
        open_files = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                for f in proc.open_files():
                    open_files.append({
                        "pid": proc.info["pid"],
                        "process_name": proc.info["name"],
                        "file_path": f.path,
                        "fd": f.fd,
                        "mode": getattr(f, "mode", ""),
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if open_files:
            self._save_evidence_csv("open_files.csv", open_files, "processes")
        return open_files

    def collect_logged_in_users(self):
        """采集当前已登录用户的信息。"""
        self._log_action("采集中", "已登录用户")
        users = []
        for user in psutil.users():
            users.append({
                "username": user.name,
                "terminal": user.terminal or "",
                "host": user.host or "",
                "started": datetime.fromtimestamp(user.started).isoformat(),
                "pid": getattr(user, "pid", ""),
            })
        self._save_evidence_csv("logged_in_users.csv", users, "users")

        # 文本格式
        text = f"已登录用户 - {datetime.now(timezone.utc).isoformat()}\n{'='*80}\n"
        for u in users:
            text += f"用户：{u['username']} | 终端：{u['terminal']} | "
            text += f"主机：{u['host']} | 登录时间：{u['started']}\n"
        self._save_evidence("logged_in_users.txt", text, "users")
        return users

    def collect_system_info(self):
        """采集系统配置和状态。"""
        self._log_action("采集中", "系统信息")
        boot_time = datetime.fromtimestamp(psutil.boot_time())
        info = {
            "hostname": self.hostname,
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "python_version": platform.python_version(),
            "boot_time": boot_time.isoformat(),
            "uptime_seconds": (datetime.now() - boot_time).total_seconds(),
            "cpu_count_physical": psutil.cpu_count(logical=False),
            "cpu_count_logical": psutil.cpu_count(logical=True),
            "memory_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            "memory_used_percent": psutil.virtual_memory().percent,
            "disk_partitions": [
                {"device": p.device, "mountpoint": p.mountpoint, "fstype": p.fstype}
                for p in psutil.disk_partitions()
            ],
            "network_interfaces": {
                name: [{"address": addr.address, "family": str(addr.family)}
                       for addr in addrs]
                for name, addrs in psutil.net_if_addrs().items()
            },
        }
        self._save_evidence(
            "system_info.json",
            json.dumps(info, indent=2),
            "system",
        )
        return info

    def collect_services(self):
        """采集运行中的服务（平台相关）。"""
        self._log_action("采集中", "运行服务")
        try:
            if platform.system() == "Windows":
                result = subprocess.run(
                    ["sc", "queryex", "type=", "service", "state=", "all"],
                    capture_output=True, text=True, timeout=30,
                )
                self._save_evidence("services_all.txt", result.stdout, "system")
            else:
                result = subprocess.run(
                    ["systemctl", "list-units", "--type=service", "--all", "--no-pager"],
                    capture_output=True, text=True, timeout=30,
                )
                self._save_evidence("systemd_services.txt", result.stdout, "system")
        except Exception as e:
            self._log_action("服务采集失败", str(e))

    def collect_scheduled_tasks(self):
        """采集计划任务 / Cron 作业。"""
        self._log_action("采集中", "计划任务")
        try:
            if platform.system() == "Windows":
                result = subprocess.run(
                    ["schtasks", "/query", "/fo", "CSV", "/v"],
                    capture_output=True, text=True, timeout=30,
                )
                self._save_evidence("scheduled_tasks.csv", result.stdout, "system")
            else:
                result = subprocess.run(
                    ["crontab", "-l"],
                    capture_output=True, text=True, timeout=10,
                )
                self._save_evidence("crontab.txt", result.stdout or "无 crontab", "system")
        except Exception as e:
            self._log_action("计划任务采集失败", str(e))

    def collect_environment_variables(self):
        """采集环境变量。"""
        self._log_action("采集中", "环境变量")
        env_data = "\n".join(f"{k}={v}" for k, v in sorted(os.environ.items()))
        self._save_evidence("environment_variables.txt", env_data, "system")

    def finalize(self):
        """生成证据清单和采集日志。"""
        # 保存采集日志
        log_path = os.path.join(self.output_dir, "collection_log.json")
        with open(log_path, "w") as f:
            json.dump(self.collection_log, f, indent=2)

        # 保存证据清单
        manifest_path = os.path.join(self.output_dir, "evidence_manifest.json")
        manifest = {
            "case_id": self.case_id,
            "hostname": self.hostname,
            "collection_start": self.collection_log[0]["timestamp"] if self.collection_log else "",
            "collection_end": datetime.now(timezone.utc).isoformat(),
            "total_evidence_items": len(self.evidence_manifest),
            "evidence": self.evidence_manifest,
        }
        with open(manifest_path, "w") as f:
            json.dump(manifest, f, indent=2)

        # 生成 SHA256 清单文本文件
        hash_manifest = os.path.join(self.output_dir, "sha256_manifest.txt")
        with open(hash_manifest, "w") as f:
            for item in self.evidence_manifest:
                f.write(f"{item['sha256']}  {item['filename']}\n")

        logger.info(f"采集完成。证据目录：{self.output_dir}")
        logger.info(f"证据条目总数：{len(self.evidence_manifest)}")
        return self.output_dir


def main():
    parser = argparse.ArgumentParser(description="易失性证据采集工具")
    parser.add_argument("--case-id", required=True, help="案件/事件 ID")
    parser.add_argument("--output-dir", default="./evidence_collection", help="输出目录")
    parser.add_argument("--skip-memory", action="store_true", help="跳过内存转储（使用专用工具）")
    parser.add_argument("--collect-all", action="store_true", help="采集所有可用证据类型")

    args = parser.parse_args()

    collector = EvidenceCollector(args.output_dir, args.case_id)

    if not args.skip_memory:
        logger.info("注意：内存获取请使用专用工具（WinPmem/LiME）从取证 USB 运行")

    # 按易失性顺序采集
    collector.collect_network_connections()
    collector.collect_arp_table()
    collector.collect_dns_cache()
    collector.collect_routing_table()
    collector.collect_running_processes()
    collector.collect_open_files()
    collector.collect_logged_in_users()
    collector.collect_system_info()
    collector.collect_services()
    collector.collect_scheduled_tasks()
    collector.collect_environment_variables()

    evidence_dir = collector.finalize()
    print(f"\n证据采集完成")
    print(f"输出目录：{evidence_dir}")
    print(f"条目总数：{len(collector.evidence_manifest)}")


if __name__ == "__main__":
    main()

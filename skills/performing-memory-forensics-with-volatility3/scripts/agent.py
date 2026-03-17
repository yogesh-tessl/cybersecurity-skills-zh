#!/usr/bin/env python3
"""使用 Volatility 3 执行内存取证的 Agent。

自动化内存转储分析，包括进程枚举、
网络连接提取、恶意软件检测和凭据
提取，通过 subprocess 调用 Volatility 3 框架。
"""

import subprocess
import json
import sys
import re
from pathlib import Path
from collections import defaultdict


class MemoryForensicsAgent:
    """自动化 Volatility 3 内存取证分析。"""

    def __init__(self, memory_dump, output_dir):
        self.memory_dump = memory_dump
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def _run_vol(self, plugin, extra_args=None):
        """执行 Volatility 3 插件并返回输出。"""
        cmd = ["vol", "-f", self.memory_dump, plugin]
        if extra_args:
            cmd.extend(extra_args)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return {"output": result.stdout, "stderr": result.stderr, "rc": result.returncode}

    def get_os_info(self):
        """从内存转储识别操作系统。"""
        result = self._run_vol("windows.info")
        if result["rc"] != 0:
            result = self._run_vol("linux.info")
        return result

    def list_processes(self):
        """列出所有运行中的进程。"""
        return self._run_vol("windows.pslist")

    def get_process_tree(self):
        """显示带父子关系的进程树。"""
        return self._run_vol("windows.pstree")

    def scan_hidden_processes(self):
        """通过池扫描检测隐藏/未链接的进程。"""
        return self._run_vol("windows.psscan")

    def detect_injected_code(self):
        """通过 malfind 插件检测进程注入。"""
        return self._run_vol("windows.malfind")

    def get_network_connections(self):
        """提取活动网络连接。"""
        return self._run_vol("windows.netscan")

    def get_command_lines(self):
        """提取所有进程的命令行参数。"""
        return self._run_vol("windows.cmdline")

    def dump_process_memory(self, pid):
        """转储特定进程的内存。"""
        dump_dir = self.output_dir / "process_dumps"
        dump_dir.mkdir(exist_ok=True)
        return self._run_vol("windows.memmap", [
            "--pid", str(pid), "--dump", "-o", str(dump_dir)
        ])

    def extract_hashes(self):
        """提取缓存的密码哈希。"""
        return self._run_vol("windows.hashdump")

    def scan_with_yara(self, yara_file):
        """使用 YARA 规则扫描内存。"""
        return self._run_vol("yarascan", ["--yara-file", yara_file])

    def get_registry_keys(self, key_path):
        """从内存中提取特定注册表键。"""
        return self._run_vol("windows.registry.printkey", ["--key", key_path])

    def list_services(self):
        """从内存中列出 Windows 服务。"""
        return self._run_vol("windows.svcscan")

    def list_loaded_modules(self):
        """列出已加载的内核模块。"""
        return self._run_vol("windows.modules")

    def scan_hidden_modules(self):
        """扫描隐藏的内核模块。"""
        return self._run_vol("windows.modscan")

    def get_dll_list(self, pid=None):
        """列出进程加载的 DLL。"""
        args = ["--pid", str(pid)] if pid else []
        return self._run_vol("windows.dlllist", args if args else None)

    def detect_anomalies(self):
        """比较 pslist 与 psscan 以查找隐藏进程。"""
        pslist = self._run_vol("windows.pslist")
        psscan = self._run_vol("windows.psscan")

        pslist_pids = set(re.findall(r"^\s*(\d+)\s", pslist["output"], re.MULTILINE))
        psscan_pids = set(re.findall(r"^\s*(\d+)\s", psscan["output"], re.MULTILINE))

        hidden = psscan_pids - pslist_pids
        return {
            "pslist_count": len(pslist_pids),
            "psscan_count": len(psscan_pids),
            "hidden_pids": sorted(hidden),
            "hidden_count": len(hidden),
        }

    def generate_report(self, yara_file=None):
        """运行全面的内存分析并生成报告。"""
        report = {
            "memory_dump": self.memory_dump,
            "os_info": self.get_os_info()["output"][:500],
        }

        report["process_list"] = self.list_processes()["output"]
        report["process_tree"] = self.get_process_tree()["output"]
        report["malfind"] = self.detect_injected_code()["output"]
        report["network"] = self.get_network_connections()["output"]
        report["cmdline"] = self.get_command_lines()["output"]
        report["hashes"] = self.extract_hashes()["output"]
        report["services"] = self.list_services()["output"][:2000]
        report["hidden_processes"] = self.detect_anomalies()

        if yara_file:
            report["yara_hits"] = self.scan_with_yara(yara_file)["output"]

        report_path = self.output_dir / "memory_forensics_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        print(f"内存取证报告：{report_path}")
        print(f"隐藏进程数：{report['hidden_processes']['hidden_count']}")
        if report["malfind"]["output"].strip():
            print("检测到 Malfind - 请查看报告了解详情")
        return report


def main():
    if len(sys.argv) < 3:
        print("用法：agent.py <memory_dump> <output_dir> [yara_rules]")
        sys.exit(1)

    memory_dump = sys.argv[1]
    output_dir = sys.argv[2]
    yara_file = sys.argv[3] if len(sys.argv) > 3 else None

    agent = MemoryForensicsAgent(memory_dump, output_dir)
    agent.generate_report(yara_file)


if __name__ == "__main__":
    main()

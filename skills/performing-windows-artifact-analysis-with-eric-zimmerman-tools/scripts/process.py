#!/usr/bin/env python3
"""
EZ Tools 取证工件处理器（EZ Tools Forensic Artifact Processor）

自动化执行 Eric Zimmerman 工具集（EZ Tools）对取证工件的处理，
并生成整合分析报告。
"""

import subprocess
import csv
import os
import sys
import json
import hashlib
from pathlib import Path
from datetime import datetime
from collections import defaultdict


class EZToolsProcessor:
    """协调 EZ Tools 对取证工件集合的处理。"""

    def __init__(self, ez_tools_path: str, evidence_path: str, output_path: str):
        self.ez_tools_path = Path(ez_tools_path)
        self.evidence_path = Path(evidence_path)
        self.output_path = Path(output_path)
        self.output_path.mkdir(parents=True, exist_ok=True)
        self.results = {}
        self.tools = {
            "MFTECmd": self.ez_tools_path / "MFTECmd.exe",
            "PECmd": self.ez_tools_path / "PECmd.exe",
            "LECmd": self.ez_tools_path / "LECmd.exe",
            "JLECmd": self.ez_tools_path / "JLECmd.exe",
            "SBECmd": self.ez_tools_path / "SBECmd.exe",
            "EvtxECmd": self.ez_tools_path / "EvtxECmd.exe",
            "RECmd": self.ez_tools_path / "RECmd.exe",
            "RBCmd": self.ez_tools_path / "RBCmd.exe",
            "AmcacheParser": self.ez_tools_path / "AmcacheParser.exe",
            "AppCompatCacheParser": self.ez_tools_path / "AppCompatCacheParser.exe",
        }

    def verify_tools(self) -> dict:
        """验证系统上哪些 EZ Tools 可用。"""
        availability = {}
        for name, path in self.tools.items():
            availability[name] = path.exists()
        return availability

    def run_tool(self, tool_name: str, args: list) -> dict:
        """以指定参数执行 EZ Tool。"""
        tool_path = self.tools.get(tool_name)
        if not tool_path or not tool_path.exists():
            return {"status": "error", "message": f"{tool_name} 未找到于 {tool_path}"}

        cmd = [str(tool_path)] + args
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300
            )
            return {
                "status": "success" if result.returncode == 0 else "error",
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": f"{tool_name} 超时（300 秒）"}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    def process_mft(self, mft_path: str = None) -> dict:
        """使用 MFTECmd 解析 $MFT 文件。"""
        if mft_path is None:
            mft_candidates = list(self.evidence_path.rglob("$MFT"))
            if not mft_candidates:
                return {"status": "skipped", "message": "未找到 $MFT"}
            mft_path = str(mft_candidates[0])

        output_file = "MFT_output.csv"
        args = ["-f", mft_path, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("MFTECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["MFT"] = result
        return result

    def process_usn_journal(self, journal_path: str = None) -> dict:
        """使用 MFTECmd 解析 USN 日志（$J）。"""
        if journal_path is None:
            j_candidates = list(self.evidence_path.rglob("$J"))
            if not j_candidates:
                return {"status": "skipped", "message": "未找到 $J"}
            journal_path = str(j_candidates[0])

        output_file = "USNJournal_output.csv"
        args = ["-f", journal_path, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("MFTECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["USNJournal"] = result
        return result

    def process_prefetch(self, prefetch_dir: str = None) -> dict:
        """使用 PECmd 解析 Prefetch 文件。"""
        if prefetch_dir is None:
            pf_candidates = list(self.evidence_path.rglob("Prefetch"))
            if not pf_candidates:
                return {"status": "skipped", "message": "未找到 Prefetch 目录"}
            prefetch_dir = str(pf_candidates[0])

        output_file = "Prefetch_output.csv"
        args = ["-d", prefetch_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("PECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["Prefetch"] = result
        return result

    def process_lnk_files(self, lnk_dir: str = None) -> dict:
        """使用 LECmd 解析 LNK 快捷方式文件。"""
        if lnk_dir is None:
            recent_candidates = list(self.evidence_path.rglob("Recent"))
            if not recent_candidates:
                return {"status": "skipped", "message": "未找到 Recent 目录"}
            lnk_dir = str(recent_candidates[0])

        output_file = "LNK_output.csv"
        args = ["-d", lnk_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("LECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["LNK"] = result
        return result

    def process_jump_lists(self, jl_dir: str = None) -> dict:
        """使用 JLECmd 解析跳转列表（Jump List）文件。"""
        if jl_dir is None:
            auto_dest = list(self.evidence_path.rglob("AutomaticDestinations"))
            if not auto_dest:
                return {"status": "skipped", "message": "未找到 AutomaticDestinations"}
            jl_dir = str(auto_dest[0])

        output_file = "JumpLists_output.csv"
        args = ["-d", jl_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("JLECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["JumpLists"] = result
        return result

    def process_event_logs(self, evtx_dir: str = None) -> dict:
        """使用 EvtxECmd 解析 Windows 事件日志。"""
        if evtx_dir is None:
            logs_candidates = list(self.evidence_path.rglob("winevt"))
            if logs_candidates:
                evtx_dir = str(logs_candidates[0] / "Logs")
            else:
                evtx_files = list(self.evidence_path.rglob("*.evtx"))
                if not evtx_files:
                    return {"status": "skipped", "message": "未找到事件日志"}
                evtx_dir = str(evtx_files[0].parent)

        output_file = "EventLogs_output.csv"
        args = ["-d", evtx_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("EvtxECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["EventLogs"] = result
        return result

    def process_shellbags(self, registry_dir: str = None) -> dict:
        """使用 SBECmd 解析 Shellbag 工件。"""
        if registry_dir is None:
            registry_dir = str(self.evidence_path)

        output_file = "Shellbags_output.csv"
        args = ["-d", registry_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("SBECmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["Shellbags"] = result
        return result

    def process_recycle_bin(self, recycle_dir: str = None) -> dict:
        """使用 RBCmd 解析回收站工件。"""
        if recycle_dir is None:
            rb_candidates = list(self.evidence_path.rglob("$Recycle.Bin"))
            if not rb_candidates:
                return {"status": "skipped", "message": "未找到 $Recycle.Bin"}
            recycle_dir = str(rb_candidates[0])

        output_file = "RecycleBin_output.csv"
        args = ["-d", recycle_dir, "--csv", str(self.output_path), "--csvf", output_file]
        result = self.run_tool("RBCmd", args)
        result["output_file"] = str(self.output_path / output_file)
        self.results["RecycleBin"] = result
        return result

    def detect_timestomping(self, mft_csv_path: str) -> list:
        """分析 MFT CSV 输出以检测时间戳篡改（timestomping）指标。"""
        timestomped = []
        try:
            with open(mft_csv_path, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    si_created = row.get("Created0x10", "")
                    fn_created = row.get("Created0x30", "")
                    if si_created and fn_created:
                        try:
                            si_dt = datetime.fromisoformat(si_created.replace("Z", "+00:00"))
                            fn_dt = datetime.fromisoformat(fn_created.replace("Z", "+00:00"))
                            if si_dt < fn_dt:
                                timestomped.append({
                                    "file": row.get("FileName", "Unknown"),
                                    "entry_number": row.get("EntryNumber", ""),
                                    "si_created": si_created,
                                    "fn_created": fn_created,
                                    "indicator": "$SI 创建时间早于 $FN 创建时间"
                                })
                        except (ValueError, TypeError):
                            continue
        except FileNotFoundError:
            return [{"error": f"MFT CSV 未找到: {mft_csv_path}"}]
        return timestomped

    def process_all(self) -> dict:
        """对取证证据运行所有可用的 EZ Tools 处理器。"""
        print("[*] 开始全面 EZ Tools 处理...")
        print(f"[*] 证据路径: {self.evidence_path}")
        print(f"[*] 输出路径: {self.output_path}")

        available = self.verify_tools()
        print(f"[*] 可用工具: {sum(v for v in available.values())}/{len(available)}")

        processors = [
            ("MFT", self.process_mft),
            ("USN 日志", self.process_usn_journal),
            ("Prefetch", self.process_prefetch),
            ("LNK 文件", self.process_lnk_files),
            ("跳转列表", self.process_jump_lists),
            ("事件日志", self.process_event_logs),
            ("Shellbags", self.process_shellbags),
            ("回收站", self.process_recycle_bin),
        ]

        for name, processor in processors:
            print(f"[*] 处理 {name}...")
            result = processor()
            status = result.get("status", "unknown")
            print(f"    [{status.upper()}] {name}")

        return self.results

    def generate_report(self) -> str:
        """生成所有处理结果的摘要报告。"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "evidence_path": str(self.evidence_path),
            "output_path": str(self.output_path),
            "results": {}
        }

        for artifact, result in self.results.items():
            report["results"][artifact] = {
                "status": result.get("status", "unknown"),
                "output_file": result.get("output_file", ""),
            }
            output_file = result.get("output_file", "")
            if output_file and os.path.exists(output_file):
                file_size = os.path.getsize(output_file)
                report["results"][artifact]["output_size_bytes"] = file_size
                with open(output_file, "rb") as f:
                    report["results"][artifact]["sha256"] = hashlib.sha256(f.read()).hexdigest()

        report_path = self.output_path / "processing_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        print(f"\n[*] 报告已保存至: {report_path}")
        return str(report_path)


def main():
    if len(sys.argv) < 4:
        print("用法: python process.py <ez_tools_path> <evidence_path> <output_path>")
        print("示例: python process.py C:\\Tools\\EZTools C:\\Cases\\Evidence C:\\Cases\\Output")
        sys.exit(1)

    ez_tools_path = sys.argv[1]
    evidence_path = sys.argv[2]
    output_path = sys.argv[3]

    processor = EZToolsProcessor(ez_tools_path, evidence_path, output_path)
    processor.process_all()
    processor.generate_report()


if __name__ == "__main__":
    main()

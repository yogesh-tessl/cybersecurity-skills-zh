#!/usr/bin/env python3
# 仅限授权测试使用
"""AFL++ 模糊测试活动管理和崩溃分类代理。"""

import json
import sys
import argparse
import os
import subprocess
import glob
from datetime import datetime


def instrument_target(source_path, output_path, compiler="afl-clang-fast",
                      sanitizer=None):
    """使用 AFL++ 插桩编译目标程序。"""
    cmd = [compiler, "-o", output_path, source_path]
    if sanitizer == "asan":
        cmd.insert(1, "-fsanitize=address")
    elif sanitizer == "ubsan":
        cmd.insert(1, "-fsanitize=undefined")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return {
        "compiler": compiler,
        "source": source_path,
        "output": output_path,
        "sanitizer": sanitizer,
        "success": result.returncode == 0,
        "stderr": result.stderr[:500] if result.stderr else "",
    }


def minimize_corpus(afl_cmin_path, target_binary, input_dir, output_dir):
    """使用 afl-cmin 最小化种子语料库。"""
    cmd = [afl_cmin_path or "afl-cmin", "-i", input_dir, "-o", output_dir,
           "--", target_binary]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    before = len(os.listdir(input_dir)) if os.path.isdir(input_dir) else 0
    after = len(os.listdir(output_dir)) if os.path.isdir(output_dir) else 0
    return {
        "before": before,
        "after": after,
        "reduction_pct": round((1 - after / max(before, 1)) * 100, 1),
        "success": result.returncode == 0,
    }


def parse_fuzzer_stats(output_dir):
    """解析 afl-fuzz 的 fuzzer_stats 文件获取活动指标。"""
    stats_path = os.path.join(output_dir, "default", "fuzzer_stats")
    if not os.path.exists(stats_path):
        stats_path = os.path.join(output_dir, "fuzzer_stats")
    if not os.path.exists(stats_path):
        return {"error": f"在 {output_dir} 中未找到 fuzzer_stats"}

    stats = {}
    with open(stats_path, "r") as f:
        for line in f:
            if ":" in line:
                key, val = line.split(":", 1)
                stats[key.strip()] = val.strip()

    return {
        "start_time": stats.get("start_time", ""),
        "last_update": stats.get("last_update", ""),
        "execs_done": int(stats.get("execs_done", 0)),
        "execs_per_sec": float(stats.get("execs_per_sec", 0)),
        "paths_total": int(stats.get("corpus_count", stats.get("paths_total", 0))),
        "paths_found": int(stats.get("paths_found", 0)),
        "unique_crashes": int(stats.get("saved_crashes", stats.get("unique_crashes", 0))),
        "unique_hangs": int(stats.get("saved_hangs", stats.get("unique_hangs", 0))),
        "stability": stats.get("stability", ""),
        "bitmap_cvg": stats.get("bitmap_cvg", ""),
        "command_line": stats.get("command_line", ""),
    }


def triage_crashes(output_dir):
    """枚举并分类 AFL++ 输出中的崩溃文件。"""
    crash_dirs = [
        os.path.join(output_dir, "default", "crashes"),
        os.path.join(output_dir, "crashes"),
    ]
    crash_dir = None
    for d in crash_dirs:
        if os.path.isdir(d):
            crash_dir = d
            break
    if not crash_dir:
        return {"crashes": [], "total": 0}

    crashes = []
    for filename in sorted(os.listdir(crash_dir)):
        if filename.startswith("README") or filename == ".state":
            continue
        filepath = os.path.join(crash_dir, filename)
        size = os.path.getsize(filepath)
        sig_parts = filename.split(",")
        signal = ""
        for part in sig_parts:
            if part.startswith("sig:"):
                signal = part.split(":")[1]
        crashes.append({
            "filename": filename,
            "size_bytes": size,
            "signal": signal,
            "path": filepath,
        })
    return {"crashes": crashes, "total": len(crashes)}


def minimize_crash(afl_tmin_path, target_binary, crash_file, output_file):
    """使用 afl-tmin 最小化崩溃测试用例。"""
    cmd = [afl_tmin_path or "afl-tmin", "-i", crash_file, "-o", output_file,
           "--", target_binary]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    orig_size = os.path.getsize(crash_file) if os.path.exists(crash_file) else 0
    min_size = os.path.getsize(output_file) if os.path.exists(output_file) else 0
    return {
        "original_size": orig_size,
        "minimized_size": min_size,
        "reduction_pct": round((1 - min_size / max(orig_size, 1)) * 100, 1),
        "success": result.returncode == 0,
    }


def run_whatsup(output_dir):
    """运行 afl-whatsup 获取多实例活动摘要。"""
    cmd = ["afl-whatsup", "-s", output_dir]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return {"output": result.stdout[:2000] if result.stdout else result.stderr[:500]}


def run_audit(args):
    """执行 AFL++ 模糊测试活动审计。"""
    print(f"\n{'='*60}")
    print(f"  AFL++ 模糊测试活动审计")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.output_dir:
        stats = parse_fuzzer_stats(args.output_dir)
        report["fuzzer_stats"] = stats
        print(f"--- 模糊器统计 ---")
        print(f"  执行次数：{stats.get('execs_done', 0):,}")
        print(f"  执行速度：{stats.get('execs_per_sec', 0)}")
        print(f"  路径数：{stats.get('paths_total', 0)}")
        print(f"  崩溃数：{stats.get('unique_crashes', 0)}")
        print(f"  挂起数：{stats.get('unique_hangs', 0)}")
        print(f"  稳定性：{stats.get('stability', '')}")
        print(f"  覆盖率：{stats.get('bitmap_cvg', '')}")

        crash_data = triage_crashes(args.output_dir)
        report["crash_triage"] = crash_data
        print(f"\n--- 崩溃分类（{crash_data['total']} 个崩溃）---")
        for c in crash_data["crashes"][:20]:
            print(f"  {c['filename']} ({c['size_bytes']}B) 信号={c['signal']}")

    if args.instrument_src and args.instrument_out:
        inst = instrument_target(args.instrument_src, args.instrument_out,
                                  sanitizer=args.sanitizer)
        report["instrumentation"] = inst
        print(f"\n--- 插桩 ---")
        print(f"  {'成功' if inst['success'] else '失败'}：{inst['source']}")

    return report


def main():
    parser = argparse.ArgumentParser(description="AFL++ 模糊测试活动代理")
    parser.add_argument("--output-dir", help="要分析的 AFL++ 输出目录")
    parser.add_argument("--instrument-src", help="要插桩的源文件")
    parser.add_argument("--instrument-out", help="插桩后二进制文件的输出路径")
    parser.add_argument("--sanitizer", choices=["asan", "ubsan"],
                        help="地址或未定义行为 Sanitizer")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str, ensure_ascii=False)
        print(f"\n[+] 报告已保存到 {args.output}")


if __name__ == "__main__":
    main()

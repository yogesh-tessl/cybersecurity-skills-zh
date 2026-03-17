#!/usr/bin/env python3
"""Windows Prefetch 文件分析 Agent，用于程序执行历史取证。"""

import struct
import os
import sys
import hashlib
import datetime
import json
import glob


def parse_prefetch_header(filepath):
    """解析 Prefetch 文件头以提取执行元数据。"""
    with open(filepath, "rb") as f:
        data = f.read()

    # 检查压缩格式（Windows 10 Prefetch 文件使用 MAM 压缩）
    if data[:4] == b"MAM\x04":
        # Windows 10 压缩格式 - 需要解压
        return {"error": "压缩的 Prefetch 文件（Windows 10 MAM 格式）- 使用 PECmd 进行完整解析",
                "compressed": True, "raw_size": len(data)}

    # 标准 Prefetch 头（版本 17、23、26、30）
    if len(data) < 84:
        return {"error": "文件太小，不是有效的 Prefetch 文件"}

    version = struct.unpack_from("<I", data, 0)[0]
    signature = data[4:8]

    if signature != b"SCCA":
        return {"error": f"无效签名: {signature.hex()}（期望 53434341）"}

    file_size = struct.unpack_from("<I", data, 12)[0]
    exe_name = data[16:76].decode("utf-16-le", errors="replace").rstrip("\x00")
    hash_value = struct.unpack_from("<I", data, 76)[0]

    result = {
        "version": version,
        "signature": signature.hex(),
        "file_size": file_size,
        "executable_name": exe_name,
        "prefetch_hash": f"0x{hash_value:08X}",
    }

    # 特定版本解析
    if version == 17:  # Windows XP
        result["format"] = "Windows XP"
        run_count = struct.unpack_from("<I", data, 144)[0]
        last_run = parse_filetime(struct.unpack_from("<Q", data, 120)[0])
        result["run_count"] = run_count
        result["last_run_time"] = last_run
    elif version == 23:  # Windows Vista/7
        result["format"] = "Windows Vista/7"
        run_count = struct.unpack_from("<I", data, 152)[0]
        last_run = parse_filetime(struct.unpack_from("<Q", data, 128)[0])
        result["run_count"] = run_count
        result["last_run_time"] = last_run
    elif version == 26:  # Windows 8/8.1
        result["format"] = "Windows 8/8.1"
        run_count = struct.unpack_from("<I", data, 208)[0]
        last_run = parse_filetime(struct.unpack_from("<Q", data, 128)[0])
        result["run_count"] = run_count
        result["last_run_time"] = last_run
    elif version == 30:  # Windows 10/11
        result["format"] = "Windows 10/11"
        result["note"] = "使用 PECmd.exe 进行完整的 Windows 10 Prefetch 解析"
    else:
        result["format"] = f"未知版本 {version}"

    return result


def parse_filetime(filetime):
    """将 Windows FILETIME（自 1601-01-01 起的 100 纳秒间隔）转换为 ISO 字符串。"""
    if filetime == 0:
        return "N/A"
    try:
        epoch = datetime.datetime(1601, 1, 1)
        delta = datetime.timedelta(microseconds=filetime // 10)
        dt = epoch + delta
        return dt.isoformat() + "Z"
    except (OverflowError, OSError):
        return "无效时间戳"


def parse_prefetch_filename(filename):
    """从格式为 APPNAME-HASH.pf 的 Prefetch 文件名中解析可执行文件名和哈希。"""
    basename = os.path.basename(filename)
    if not basename.upper().endswith(".PF"):
        return None, None
    name_part = basename[:-3]  # 去除 .pf
    parts = name_part.rsplit("-", 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    return name_part, None


def scan_prefetch_directory(prefetch_dir):
    """扫描 Prefetch 文件目录并提取执行历史。"""
    results = []
    pf_files = glob.glob(os.path.join(prefetch_dir, "*.pf"))
    pf_files.extend(glob.glob(os.path.join(prefetch_dir, "*.PF")))

    for pf_file in sorted(set(pf_files)):
        exe_name, pf_hash = parse_prefetch_filename(pf_file)
        header = parse_prefetch_header(pf_file)
        results.append({
            "file": os.path.basename(pf_file),
            "parsed_name": exe_name,
            "parsed_hash": pf_hash,
            "file_modified": datetime.datetime.fromtimestamp(
                os.path.getmtime(pf_file)).isoformat(),
            "header": header,
        })
    return results


SUSPICIOUS_EXECUTABLES = [
    "MIMIKATZ", "PSEXEC", "WMIC", "PROCDUMP", "RUBEUS", "SEATBELT",
    "BLOODHOUND", "SHARPHOUND", "LAZAGNE", "SECRETSDUMP", "NTDSUTIL",
    "CERTUTIL", "BITSADMIN", "MSHTA", "REGSVR32", "RUNDLL32",
    "CSCRIPT", "WSCRIPT", "POWERSHELL", "CMD", "MSBUILD",
    "INSTALLUTIL", "REGASM", "REGSVCS", "XWIZARD",
    "NETCAT", "NCAT", "NC", "NMAP", "MASSCAN",
    "RAR", "7Z", "WINRAR", "RCLONE",
]


def detect_suspicious_execution(prefetch_results):
    """标记可疑或已知攻击者工具的 Prefetch 文件。"""
    findings = []
    for result in prefetch_results:
        name = (result.get("parsed_name") or "").upper()
        for sus in SUSPICIOUS_EXECUTABLES:
            if sus in name:
                findings.append({
                    "severity": "HIGH",
                    "executable": result.get("parsed_name"),
                    "file": result.get("file"),
                    "reason": f"已知攻击性/双用途工具: {sus}",
                    "run_count": result.get("header", {}).get("run_count"),
                    "last_run": result.get("header", {}).get("last_run_time"),
                })
                break
    return findings


def build_execution_timeline(prefetch_results):
    """建立程序执行的时间线。"""
    timeline = []
    for result in prefetch_results:
        header = result.get("header", {})
        last_run = header.get("last_run_time")
        if last_run and last_run not in ("N/A", "无效时间戳"):
            timeline.append({
                "timestamp": last_run,
                "executable": result.get("parsed_name"),
                "run_count": header.get("run_count"),
                "prefetch_file": result.get("file"),
            })
    return sorted(timeline, key=lambda x: x["timestamp"])


def run_pecmd(prefetch_path, output_dir=None):
    """运行 Eric Zimmerman 的 PECmd 进行全面的 Prefetch 解析。"""
    cmd = f"PECmd.exe -f {prefetch_path}"
    if output_dir:
        cmd += f" --csv {output_dir}"
    import subprocess
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
    return result.stdout, result.returncode


if __name__ == "__main__":
    print("=" * 60)
    print("Windows Prefetch 文件分析 Agent")
    print("执行历史、时间线建立、可疑工具检测")
    print("=" * 60)

    target = sys.argv[1] if len(sys.argv) > 1 else None

    if target and os.path.exists(target):
        if os.path.isdir(target):
            print(f"\n[*] 正在扫描 Prefetch 目录: {target}")
            results = scan_prefetch_directory(target)
            print(f"[*] 发现 {len(results)} 个 Prefetch 文件")

            print("\n--- 执行历史 ---")
            for r in results[:20]:
                header = r.get("header", {})
                name = r.get("parsed_name", "?")
                count = header.get("run_count", "?")
                last = header.get("last_run_time", "?")
                print(f"  {name:30s} 运行次数={count} 最后={last}")

            print("\n--- 可疑可执行文件 ---")
            suspicious = detect_suspicious_execution(results)
            for s in suspicious:
                print(f"  [!] {s['executable']}: {s['reason']} "
                      f"(运行次数={s['run_count']}, 最后={s['last_run']})")

            print("\n--- 执行时间线 ---")
            timeline = build_execution_timeline(results)
            for t in timeline[-20:]:
                print(f"  {t['timestamp']} | {t['executable']} (x{t['run_count']})")
        else:
            print(f"\n[*] 正在分析: {target}")
            exe_name, pf_hash = parse_prefetch_filename(target)
            print(f"  名称: {exe_name}, 哈希: {pf_hash}")
            header = parse_prefetch_header(target)
            print(f"  {json.dumps(header, indent=2)}")
    else:
        print(f"\n[演示] 用法:")
        print(f"  python agent.py <prefetch_dir>    # 分析所有 .pf 文件")
        print(f"  python agent.py <file.pf>         # 分析单个 Prefetch 文件")

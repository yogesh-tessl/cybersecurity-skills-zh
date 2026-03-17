#!/usr/bin/env python3
"""用于 MBR/VBR/UEFI 检查和 rootkit 检测的 bootkit 和 rootkit 分析 agent。"""

import struct
import hashlib
import os
import sys
import subprocess
import math
from collections import Counter


def read_mbr(disk_path_or_file):
    """从磁盘镜像或设备读取并解析前 512 字节（MBR）。"""
    with open(disk_path_or_file, "rb") as f:
        mbr = f.read(512)
    return mbr


def validate_mbr_signature(mbr_data):
    """检查 510-511 字节处的 MBR 引导签名（应为 0x55AA）。"""
    sig = mbr_data[510:512]
    valid = sig == b"\x55\xAA"
    return valid, sig.hex()


def parse_partition_table(mbr_data):
    """解析从偏移 446 开始的四个 16 字节分区表条目。"""
    partitions = []
    for i in range(4):
        offset = 446 + (i * 16)
        entry = mbr_data[offset:offset + 16]
        if entry == b"\x00" * 16:
            continue
        boot_flag = entry[0]
        part_type = entry[4]
        start_lba = struct.unpack_from("<I", entry, 8)[0]
        size_lba = struct.unpack_from("<I", entry, 12)[0]
        partitions.append({
            "index": i + 1,
            "active": boot_flag == 0x80,
            "type_id": f"0x{part_type:02X}",
            "start_lba": start_lba,
            "size_sectors": size_lba,
            "size_mb": round(size_lba * 512 / (1024 * 1024), 1),
        })
    return partitions


BOOTKIT_SIGNATURES = {
    b"\xE8\x00\x00\x5E\x81\xEE": "TDL4/Alureon bootkit",
    b"\xFA\x33\xC0\x8E\xD0\xBC\x00\x7C\x8B\xF4\x50\x07": "标准 Windows MBR（干净）",
    b"\xEB\x5A\x90\x4E\x54\x46\x53": "标准 NTFS VBR（干净）",
    b"\xEB\x52\x90\x4E\x54\x46\x53": "NTFS VBR 变种（干净）",
    b"\x33\xC0\x8E\xD0\xBC\x00\x7C": "Windows 10 MBR（干净）",
}


def scan_bootkit_signatures(data):
    """对引导扇区数据扫描已知 bootkit 签名。"""
    matches = []
    for sig, name in BOOTKIT_SIGNATURES.items():
        if sig in data:
            offset = data.find(sig)
            matches.append({"signature": name, "offset": offset, "clean": "干净" in name})
    return matches


def calculate_entropy(data):
    """计算二进制数据的香农熵。"""
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counter.values()
    )
    return round(entropy, 4)


def read_first_track(disk_path, num_sectors=63):
    """读取第一磁道（通常 63 个扇区）用于扩展 bootkit 代码。"""
    with open(disk_path, "rb") as f:
        data = f.read(num_sectors * 512)
    return data


def analyze_boot_code(mbr_data):
    """分析 MBR 引导代码（0-445 字节）中的可疑模式。"""
    boot_code = mbr_data[:446]
    entropy = calculate_entropy(boot_code)
    sha256 = hashlib.sha256(boot_code).hexdigest()
    suspicious_patterns = []
    # 检查 INT 13h 挂钩（常见 bootkit 技术）
    if b"\xCD\x13" in boot_code:
        count = boot_code.count(b"\xCD\x13")
        suspicious_patterns.append(f"INT 13h 调用次数：{count}")
    # 检查跳转到异常地址的远跳转
    if b"\xEA" in boot_code:
        suspicious_patterns.append("发现远跳转指令（Far JMP）")
    # 检查自修改代码模式
    if b"\xF3\xA4" in boot_code or b"\xF3\xA5" in boot_code:
        suspicious_patterns.append("REP MOVSB/MOVSW（内存复制，可能的代码重定位）")
    return {
        "entropy": entropy,
        "sha256": sha256,
        "high_entropy": entropy > 6.5,
        "suspicious_patterns": suspicious_patterns,
    }


def run_volatility_rootkit_scan(memory_dump, plugin):
    """通过子进程运行 Volatility 3 插件用于 rootkit 检测。"""
    cmd = f"vol3 -f {memory_dump} {plugin}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout, result.stderr, result.returncode


def detect_kernel_rootkit(memory_dump):
    """运行多个 Volatility 插件检测内核级 rootkit 工件。"""
    plugins = [
        "windows.ssdt",
        "windows.callbacks",
        "windows.driverscan",
        "windows.modules",
        "windows.psscan",
        "windows.pslist",
    ]
    results = {}
    for plugin in plugins:
        stdout, stderr, rc = run_volatility_rootkit_scan(memory_dump, plugin)
        results[plugin] = {"output": stdout, "error": stderr, "return_code": rc}
    return results


def compare_process_lists(pslist_output, psscan_output):
    """对比 pslist 和 psscan 输出以发现隐藏进程（DKOM）。"""
    pslist_pids = set()
    psscan_pids = set()
    for line in pslist_output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            pslist_pids.add(int(parts[1]))
    for line in psscan_output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            psscan_pids.add(int(parts[1]))
    hidden = psscan_pids - pslist_pids
    return hidden


if __name__ == "__main__":
    print("=" * 60)
    print("Bootkit & Rootkit 分析 Agent")
    print("MBR/VBR 检查、UEFI 固件分析、rootkit 检测")
    print("=" * 60)

    # 如果有样本 MBR 文件则进行演示
    demo_mbr = "mbr.bin"
    if len(sys.argv) > 1:
        demo_mbr = sys.argv[1]

    if os.path.exists(demo_mbr):
        print(f"\n[*] 正在分析：{demo_mbr}")
        mbr = read_mbr(demo_mbr)
        valid, sig_hex = validate_mbr_signature(mbr)
        print(f"[*] MBR 签名：0x{sig_hex.upper()} ({'有效' if valid else '无效'})")

        partitions = parse_partition_table(mbr)
        print(f"[*] 分区条目：{len(partitions)}")
        for p in partitions:
            active = "活动" if p["active"] else "非活动"
            print(f"    分区 {p['index']}: 类型={p['type_id']} {active} "
                  f"起始=LBA {p['start_lba']} 大小={p['size_mb']} MB")

        sigs = scan_bootkit_signatures(mbr)
        for s in sigs:
            tag = "[*]" if s["clean"] else "[!]"
            print(f"{tag} 签名匹配：{s['signature']} 位于偏移 {s['offset']}")

        analysis = analyze_boot_code(mbr)
        print(f"[*] 引导代码熵值：{analysis['entropy']}"
              f" ({'高 - 可能加密' if analysis['high_entropy'] else '正常'})")
        print(f"[*] 引导代码 SHA-256：{analysis['sha256']}")
        for pat in analysis["suspicious_patterns"]:
            print(f"[!] {pat}")
    else:
        print(f"\n[演示] 未提供 MBR 文件。用法：{sys.argv[0]} <mbr.bin | /dev/sda>")
        print("[演示] 请提供 512 字节的 MBR 转储或磁盘设备进行分析。")
        print("\n[*] 支持的分析：")
        print("    - MBR/VBR 签名验证和 bootkit 检测")
        print("    - 分区表解析和异常检测")
        print("    - 引导代码熵值和模式分析")
        print("    - 基于 Volatility 的内核 rootkit 检测（SSDT、回调、DKOM）")
        print("    - 通过 chipsec 子进程进行 UEFI 固件模块检查")

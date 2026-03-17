#!/usr/bin/env python3
"""使用 dd 和 dcfldd 进行取证磁盘镜像获取的 Agent，带哈希验证功能。"""

import subprocess
import hashlib
import os
import sys
import datetime
import json


def run_cmd(cmd, capture=True):
    """执行 shell 命令并返回输出。"""
    result = subprocess.run(cmd, shell=True, capture_output=capture, text=True)
    return result.stdout.strip(), result.stderr.strip(), result.returncode


def list_block_devices():
    """枚举已连接的块设备。"""
    stdout, _, rc = run_cmd("lsblk -J -o NAME,SIZE,TYPE,MOUNTPOINT,MODEL,SERIAL,RO")
    if rc == 0 and stdout:
        return json.loads(stdout)
    return {"blockdevices": []}


def check_write_protection(device):
    """验证设备是否已设置为只读模式。"""
    stdout, _, rc = run_cmd(f"blockdev --getro {device}")
    if rc == 0:
        return stdout.strip() == "1"
    return False


def enable_write_protection(device):
    """在目标设备上启用软件写保护。"""
    _, _, rc = run_cmd(f"blockdev --setro {device}")
    if rc != 0:
        print(f"[错误] 无法将 {device} 设置为只读。请以 root 身份运行。")
        return False
    if check_write_protection(device):
        print(f"[成功] 已在 {device} 上启用写保护")
        return True
    print(f"[错误] {device} 的写保护验证失败")
    return False


def compute_hash(path, algorithm="sha256", block_size=65536):
    """计算文件或设备的 SHA-256 或 MD5 哈希值。"""
    h = hashlib.new(algorithm)
    try:
        with open(path, "rb") as f:
            while True:
                block = f.read(block_size)
                if not block:
                    break
                h.update(block)
    except PermissionError:
        print(f"[错误] 读取 {path} 时权限被拒绝。请以 root 身份运行。")
        return None
    except FileNotFoundError:
        print(f"[错误] 路径未找到: {path}")
        return None
    return h.hexdigest()


def acquire_with_dd(source, destination, block_size=4096, log_file=None):
    """使用 dd 获取取证镜像，带错误处理。"""
    cmd = (
        f"dd if={source} of={destination} bs={block_size} "
        f"conv=noerror,sync status=progress"
    )
    if log_file:
        cmd += f" 2>&1 | tee {log_file}"
    print(f"[*] 开始 dd 获取: {source} -> {destination}")
    print(f"[*] 块大小: {block_size}")
    start = datetime.datetime.utcnow()
    _, stderr, rc = run_cmd(cmd, capture=False)
    elapsed = (datetime.datetime.utcnow() - start).total_seconds()
    print(f"[*] 获取完成，耗时 {elapsed:.1f} 秒 (rc={rc})")
    return rc == 0


def acquire_with_dcfldd(source, destination, hash_alg="sha256", hash_log=None,
                        error_log=None, block_size=4096, split_size=None):
    """使用 dcfldd 获取取证镜像，带内置哈希功能。"""
    cmd = f"dcfldd if={source} of={destination} bs={block_size} conv=noerror,sync"
    cmd += f" hash={hash_alg}"
    if hash_log:
        cmd += f" hashlog={hash_log}"
    cmd += " hashwindow=1G"
    if error_log:
        cmd += f" errlog={error_log}"
    if split_size:
        cmd += f" split={split_size} splitformat=aa"
    print(f"[*] 开始 dcfldd 获取: {source} -> {destination}")
    start = datetime.datetime.utcnow()
    _, stderr, rc = run_cmd(cmd, capture=False)
    elapsed = (datetime.datetime.utcnow() - start).total_seconds()
    print(f"[*] dcfldd 完成，耗时 {elapsed:.1f} 秒 (rc={rc})")
    return rc == 0


def verify_image(source, image_path, algorithm="sha256"):
    """通过比较源和获取镜像的哈希值来验证镜像完整性。"""
    print(f"[*] 计算源的 {algorithm} 哈希值: {source}")
    source_hash = compute_hash(source, algorithm)
    print(f"    源哈希值:  {source_hash}")
    print(f"[*] 计算镜像的 {algorithm} 哈希值: {image_path}")
    image_hash = compute_hash(image_path, algorithm)
    print(f"    镜像哈希值:   {image_hash}")
    if source_hash and image_hash:
        match = source_hash == image_hash
        status = "通过" if match else "失败"
        print(f"[{'成功' if match else '失败'}] 验证结果: {status}")
        return match, source_hash, image_hash
    return False, source_hash, image_hash


def generate_report(case_dir, source_device, image_path, tool_used,
                    source_hash, image_hash, verified, elapsed_seconds=0):
    """生成取证获取报告。"""
    report = {
        "report_type": "Disk Image Acquisition",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "case_directory": case_dir,
        "source_device": source_device,
        "image_file": image_path,
        "acquisition_tool": tool_used,
        "block_size": 4096,
        "source_hash_sha256": source_hash,
        "image_hash_sha256": image_hash,
        "hash_verified": verified,
        "duration_seconds": elapsed_seconds,
    }
    report_path = os.path.join(case_dir, "acquisition_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[*] 报告已保存至 {report_path}")
    return report


if __name__ == "__main__":
    print("=" * 60)
    print("取证磁盘镜像获取 Agent")
    print("工具: dd / dcfldd 带 SHA-256 验证")
    print("=" * 60)

    # 演示: 列出块设备
    print("\n[*] 正在枚举块设备...")
    devices = list_block_devices()
    for dev in devices.get("blockdevices", []):
        name = dev.get("name", "?")
        size = dev.get("size", "?")
        dtype = dev.get("type", "?")
        model = dev.get("model", "N/A")
        ro = "只读" if dev.get("ro") else "读写"
        print(f"    /dev/{name}  {size}  {dtype}  {model}  [{ro}]")

    # 演示工作流程（预演模式）
    demo_source = "/dev/sdb"
    demo_case = "/cases/demo-case/images"
    demo_image = os.path.join(demo_case, "evidence.dd")

    print(f"\n[演示] {demo_source} 的获取工作流程:")
    print(f"  1. 启用写保护: blockdev --setro {demo_source}")
    print(f"  2. 使用 dcfldd 获取: dcfldd if={demo_source} of={demo_image} "
          f"hash=sha256 hashwindow=1G bs=4096 conv=noerror,sync")
    print(f"  3. 验证: 比较 {demo_source} 和 {demo_image} 的 SHA-256")
    print(f"  4. 生成带证据监管链元数据的获取报告")
    print("\n[*] Agent 就绪。请提供源设备和案件目录以开始操作。")

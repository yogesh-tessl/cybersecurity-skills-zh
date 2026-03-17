#!/usr/bin/env python3
"""使用 The Sleuth Kit (TSK) 命令行工具进行取证磁盘镜像分析的 Agent。"""

import subprocess
import os
import sys
import json
import csv
import datetime


def run_cmd(cmd):
    """执行 shell 命令并返回输出。"""
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout.strip(), result.stderr.strip(), result.returncode


def get_image_info(image_path):
    """使用 img_stat 获取磁盘镜像元数据。"""
    stdout, _, rc = run_cmd(f"img_stat {image_path}")
    if rc == 0:
        info = {}
        for line in stdout.splitlines():
            if ":" in line:
                key, _, val = line.partition(":")
                info[key.strip()] = val.strip()
        return info
    return None


def list_partitions(image_path):
    """使用 mmls 列出分区布局。"""
    stdout, _, rc = run_cmd(f"mmls {image_path}")
    partitions = []
    if rc == 0:
        for line in stdout.splitlines():
            parts = line.split()
            if len(parts) >= 6 and parts[2].isdigit():
                partitions.append({
                    "slot": parts[0].rstrip(":"),
                    "start": int(parts[2]),
                    "end": int(parts[3]),
                    "length": int(parts[4]),
                    "description": " ".join(parts[5:]),
                })
    return partitions


def list_files(image_path, offset, path="/", recursive=False):
    """使用 fls 列出分区中的文件。"""
    flags = "-r" if recursive else ""
    cmd = f"fls {flags} -o {offset} {image_path}"
    if path != "/":
        cmd += f" -D {path}"
    stdout, _, rc = run_cmd(cmd)
    files = []
    if rc == 0:
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t", 1)
            if len(parts) == 2:
                meta = parts[0].strip()
                name = parts[1].strip()
                deleted = meta.startswith("*")
                file_type = "d" if "d/" in meta else "r"
                inode = ""
                for token in meta.split():
                    if "-" in token and token.replace("-", "").isdigit():
                        inode = token
                        break
                files.append({
                    "name": name,
                    "inode": inode,
                    "type": "directory" if file_type == "d" else "file",
                    "deleted": deleted,
                })
    return files


def list_deleted_files(image_path, offset):
    """使用 fls -rd 仅列出已删除文件。"""
    stdout, _, rc = run_cmd(f"fls -rd -o {offset} {image_path}")
    deleted = []
    if rc == 0:
        for line in stdout.splitlines():
            line = line.strip()
            if line:
                deleted.append(line)
    return deleted


def recover_file(image_path, offset, inode, output_path):
    """使用 icat 通过 inode 恢复文件。"""
    cmd = f"icat -o {offset} {image_path} {inode} > {output_path}"
    _, _, rc = run_cmd(cmd)
    return rc == 0


def get_file_metadata(image_path, offset, inode):
    """使用 istat 获取详细文件元数据。"""
    stdout, _, rc = run_cmd(f"istat -o {offset} {image_path} {inode}")
    return stdout if rc == 0 else None


def create_bodyfile(image_path, offset, output_path):
    """生成用于时间线创建的 TSK bodyfile。"""
    cmd = f'fls -r -m "/" -o {offset} {image_path} > {output_path}'
    _, _, rc = run_cmd(cmd)
    return rc == 0


def generate_timeline(bodyfile_path, output_csv, start_date=None, end_date=None):
    """使用 mactime 从 bodyfile 生成时间线。"""
    cmd = f"mactime -b {bodyfile_path} -d"
    if start_date and end_date:
        cmd += f" {start_date}..{end_date}"
    cmd += f" > {output_csv}"
    _, _, rc = run_cmd(cmd)
    return rc == 0


def search_keywords(image_path, offset, keyword):
    """在磁盘镜像中搜索关键词字符串。"""
    cmd = f'srch_strings -a -o {offset} {image_path} | grep -i "{keyword}"'
    stdout, _, rc = run_cmd(cmd)
    return stdout.splitlines() if rc == 0 else []


def find_file_signature(image_path, offset, hex_signature):
    """使用 sigfind 在扇区级别查找文件特征。"""
    stdout, _, rc = run_cmd(f"sigfind -o {offset} {image_path} {hex_signature}")
    return stdout if rc == 0 else None


def analyze_image(image_path, case_dir):
    """对磁盘镜像运行完整的自动化分析工作流程。"""
    os.makedirs(case_dir, exist_ok=True)
    results = {"image": image_path, "timestamp": datetime.datetime.utcnow().isoformat()}

    print(f"[*] 获取镜像信息...")
    results["image_info"] = get_image_info(image_path)

    print(f"[*] 分析分区布局...")
    partitions = list_partitions(image_path)
    results["partitions"] = partitions

    for part in partitions:
        if "NTFS" in part.get("description", "") or "Linux" in part.get("description", ""):
            offset = part["start"]
            print(f"[*] 列出偏移量 {offset} 处的文件 ({part['description']})...")
            files = list_files(image_path, offset, recursive=True)
            results[f"files_offset_{offset}"] = {
                "total": len(files),
                "deleted": sum(1 for f in files if f["deleted"]),
            }
            print(f"    总计: {len(files)}, 已删除: {results[f'files_offset_{offset}']['deleted']}")

            print(f"[*] 创建 bodyfile 用于时间线分析...")
            bf_path = os.path.join(case_dir, f"bodyfile_{offset}.txt")
            create_bodyfile(image_path, offset, bf_path)

            tl_path = os.path.join(case_dir, f"timeline_{offset}.csv")
            generate_timeline(bf_path, tl_path)

    report_path = os.path.join(case_dir, "analysis_summary.json")
    with open(report_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"[*] 摘要已保存至 {report_path}")
    return results


if __name__ == "__main__":
    print("=" * 60)
    print("磁盘镜像取证分析 Agent")
    print("工具: The Sleuth Kit (fls, icat, mmls, mactime)")
    print("=" * 60)

    if len(sys.argv) > 1:
        image = sys.argv[1]
        case = sys.argv[2] if len(sys.argv) > 2 else "/tmp/autopsy_case"
        if os.path.exists(image):
            analyze_image(image, case)
        else:
            print(f"[错误] 镜像未找到: {image}")
    else:
        print("\n[演示] 用法: python agent.py <disk_image.dd> [case_directory]")
        print("[*] 支持的操作:")
        print("    - 分区枚举 (mmls)")
        print("    - 带已删除文件恢复的文件列表 (fls, icat)")
        print("    - 时间线生成 (mactime)")
        print("    - 关键词搜索 (srch_strings)")
        print("    - 文件特征检测 (sigfind)")

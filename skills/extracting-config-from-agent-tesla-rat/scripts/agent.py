#!/usr/bin/env python3
"""从 Agent Tesla RAT 样本中提取配置信息的 agent（恶意软件分析）。"""

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
from datetime import datetime, timezone


AGENT_TESLA_INDICATORS = {
    "strings": [
        "smtp.gmail.com", "smtp.yandex.com", "SmtpPort",
        "KeyboardHook", "ClipboardLogger", "ScreenCapture",
        "GetClipboardData", "GetForegroundWindow",
        "Mozilla/5.0", "passwords.txt",
    ],
    "namespaces": [
        "AgentTesla", "WebMonitor", "HPDefender",
        "GodMode", "AKStealer", "Origin Logger",
    ],
}


def compute_file_hashes(file_path):
    """计算文件的 MD5、SHA1、SHA256 哈希值。"""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def extract_strings(file_path, min_len=6):
    """从二进制文件中提取 ASCII 和宽字符字符串。"""
    strings = []
    with open(file_path, "rb") as f:
        data = f.read()
    # ASCII 字符串
    for match in re.finditer(rb'[\x20-\x7e]{%d,}' % min_len, data):
        strings.append(match.group().decode("ascii", errors="replace"))
    # 宽字符字符串（UTF-16LE）
    for match in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % min_len, data):
        try:
            strings.append(match.group().decode("utf-16-le", errors="replace"))
        except UnicodeDecodeError:
            pass
    return strings


def find_smtp_config(strings_list):
    """从字符串痕迹中提取 SMTP 配置。"""
    config = {"smtp_server": None, "smtp_port": None, "email": None, "password": None}
    for s in strings_list:
        if re.match(r'smtp\.\w+\.\w+', s, re.I):
            config["smtp_server"] = s
        if re.match(r'^\d{2,5}$', s) and int(s) in (25, 465, 587, 2525):
            config["smtp_port"] = int(s)
        if re.match(r'[\w.+-]+@[\w-]+\.[\w.]+', s):
            config["email"] = s
    return config


def find_ftp_config(strings_list):
    """提取 FTP 数据泄露配置。"""
    config = {"ftp_server": None, "ftp_user": None, "ftp_password": None}
    for s in strings_list:
        if re.match(r'ftp\.\w+\.\w+', s, re.I):
            config["ftp_server"] = s
        if "ftp://" in s.lower():
            config["ftp_url"] = s
    return config


def find_telegram_config(strings_list):
    """提取 Telegram Bot 数据泄露配置。"""
    config = {"bot_token": None, "chat_id": None}
    for s in strings_list:
        if re.match(r'\d{8,12}:[A-Za-z0-9_-]{35}', s):
            config["bot_token"] = s
        if re.match(r'^-?\d{9,13}$', s):
            config["chat_id"] = s
    return config


def decode_base64_strings(strings_list):
    """尝试解码 Base64 编码的配置字符串。"""
    decoded = []
    for s in strings_list:
        if len(s) > 20 and re.match(r'^[A-Za-z0-9+/=]+$', s):
            try:
                d = base64.b64decode(s).decode("utf-8", errors="replace")
                if any(c.isprintable() for c in d) and len(d) > 4:
                    decoded.append({"encoded": s[:40], "decoded": d[:100]})
            except Exception:
                pass
    return decoded


def analyze_sample(file_path):
    """对疑似 Agent Tesla 样本进行完整分析。"""
    hashes = compute_file_hashes(file_path)
    strings = extract_strings(file_path)

    indicators_found = []
    for indicator in AGENT_TESLA_INDICATORS["strings"]:
        if any(indicator.lower() in s.lower() for s in strings):
            indicators_found.append(indicator)

    smtp = find_smtp_config(strings)
    ftp = find_ftp_config(strings)
    telegram = find_telegram_config(strings)
    b64_decoded = decode_base64_strings(strings)

    return {
        "file": file_path,
        "file_size": os.path.getsize(file_path),
        "hashes": hashes,
        "agent_tesla_indicators": indicators_found,
        "is_agent_tesla": len(indicators_found) >= 3,
        "config": {
            "smtp": smtp,
            "ftp": ftp,
            "telegram": telegram,
        },
        "base64_decoded": b64_decoded[:10],
        "total_strings": len(strings),
    }


def main():
    parser = argparse.ArgumentParser(
        description="从 Agent Tesla RAT 样本中提取配置信息"
    )
    parser.add_argument("sample", help="疑似 Agent Tesla 样本的路径")
    parser.add_argument("--output", "-o", help="输出 JSON 报告")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    print("[*] Agent Tesla 配置提取 Agent")
    result = analyze_sample(args.sample)

    print(f"[*] SHA256：{result['hashes']['sha256']}")
    print(f"[*] Agent Tesla 指标数：{len(result['agent_tesla_indicators'])}")
    print(f"[*] 疑似 Agent Tesla：{result['is_agent_tesla']}")

    if result["config"]["smtp"]["smtp_server"]:
        print(f"[*] SMTP C2：{result['config']['smtp']['smtp_server']}")
    if result["config"]["telegram"]["bot_token"]:
        print(f"[*] 发现 Telegram Bot")

    report = {"timestamp": datetime.now(timezone.utc).isoformat(), "analysis": result}

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[*] 报告已保存到 {args.output}")
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

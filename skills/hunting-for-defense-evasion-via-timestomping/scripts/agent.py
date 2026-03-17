#!/usr/bin/env python3
"""用于 NTFS MFT 分析的时间戳篡改检测 agent。

通过比较 NTFS 主文件表条目中的 $STANDARD_INFORMATION 和 $FILE_NAME
时间戳，检测 MITRE T1070.006（时间戳篡改）。识别异常纳秒模式和时序不一致。
"""

import argparse
import csv
import json
import os
import re
import sys
import datetime


TIMESTOMP_INDICATORS = {
    "zero_nanoseconds": "纳秒字段恰好为 0000000（时间戳篡改工具的常见特征）",
    "si_before_fn": "$STANDARD_INFORMATION 创建时间早于 $FILE_NAME 创建时间",
    "future_timestamp": "时间戳为未来时间",
    "pre_os_timestamp": "时间戳早于操作系统安装时间",
    "round_seconds": "时间戳秒数完全整齐（无小数部分）",
}


def parse_mft_csv(csv_path):
    """解析 analyzeMFT CSV 输出进行时间戳分析。"""
    entries = []
    try:
        with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                entry = {
                    "record_number": row.get("Record Number", ""),
                    "filename": row.get("Filename", row.get("Good", "")),
                    "si_created": row.get("SI Created", row.get("STD_INFO Creation date", "")),
                    "si_modified": row.get("SI Modified", row.get("STD_INFO Modification date", "")),
                    "si_accessed": row.get("SI Accessed", row.get("STD_INFO Access date", "")),
                    "si_entry_modified": row.get("SI Entry Modified", row.get("STD_INFO Entry date", "")),
                    "fn_created": row.get("FN Created", row.get("FN Creation date", "")),
                    "fn_modified": row.get("FN Modified", row.get("FN Modification date", "")),
                    "fn_accessed": row.get("FN Accessed", row.get("FN Access date", "")),
                    "fn_entry_modified": row.get("FN Entry Modified", row.get("FN Entry date", "")),
                    "in_use": row.get("Active", row.get("In Use", "")).lower() in ("true", "1", "yes"),
                }
                if entry["filename"]:
                    entries.append(entry)
    except FileNotFoundError:
        return {"error": f"文件未找到：{csv_path}"}
    return entries


def parse_timestamp(ts_str):
    """将各种时间戳格式解析为 datetime 对象。"""
    if not ts_str or ts_str in ("", "NoFNDate", "N/A"):
        return None
    formats = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ]
    for fmt in formats:
        try:
            return datetime.datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return None


def detect_timestomping(entries, os_install_date=None):
    """分析 MFT 条目，检测时间戳篡改指标。"""
    if os_install_date is None:
        os_install_date = datetime.datetime(2020, 1, 1)
    now = datetime.datetime.now()
    findings = []

    for entry in entries:
        if isinstance(entry, dict) and "error" in entry:
            continue
        reasons = []
        si_created = parse_timestamp(entry.get("si_created", ""))
        fn_created = parse_timestamp(entry.get("fn_created", ""))

        # 检查纳秒是否为零
        si_str = entry.get("si_created", "")
        if ".0000000" in si_str or (si_str and re.search(r"\.\d{6}0$", si_str)):
            reasons.append("zero_nanoseconds")

        # 检查 SI 是否早于 FN（最可靠的指标）
        if si_created and fn_created:
            if si_created < fn_created - datetime.timedelta(seconds=2):
                reasons.append("si_before_fn")

        # 检查未来时间戳
        if si_created and si_created > now + datetime.timedelta(days=1):
            reasons.append("future_timestamp")

        # 检查早于操作系统安装的时间戳
        if si_created and si_created < os_install_date:
            if fn_created and fn_created >= os_install_date:
                reasons.append("pre_os_timestamp")

        # 检查完全整齐的时间戳
        if si_created and si_created.microsecond == 0:
            si_mod = parse_timestamp(entry.get("si_modified", ""))
            if si_mod and si_mod.microsecond == 0:
                reasons.append("round_seconds")

        if reasons:
            findings.append({
                "filename": entry.get("filename", ""),
                "record_number": entry.get("record_number", ""),
                "si_created": entry.get("si_created", ""),
                "fn_created": entry.get("fn_created", ""),
                "indicators": reasons,
                "descriptions": [TIMESTOMP_INDICATORS.get(r, r) for r in reasons],
                "confidence": "HIGH" if "si_before_fn" in reasons else "MEDIUM",
                "mitre": "T1070.006",
            })

    return findings


def generate_report(entries, findings):
    """生成时间戳篡改分析报告。"""
    return {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "total_mft_entries": len(entries) if isinstance(entries, list) else 0,
        "total_findings": len(findings),
        "high_confidence": sum(1 for f in findings if f.get("confidence") == "HIGH"),
        "medium_confidence": sum(1 for f in findings if f.get("confidence") == "MEDIUM"),
        "indicator_counts": dict(collections.Counter(
            ind for f in findings for ind in f.get("indicators", [])
        )) if findings else {},
        "mitre_technique": "T1070.006 - 指标移除：时间戳篡改",
    }


# 生成报告所需的 collections 模块
import collections


def main():
    parser = argparse.ArgumentParser(
        description="通过 MFT 分析检测 NTFS 时间戳篡改（MITRE T1070.006）"
    )
    parser.add_argument("mft_csv", nargs="?", help="analyzeMFT CSV 输出文件路径")
    parser.add_argument("--os-install", help="操作系统安装日期（YYYY-MM-DD），用于基线比较")
    parser.add_argument("--high-only", action="store_true", help="仅显示高置信度发现")
    parser.add_argument("--output", "-o", help="输出 JSON 报告路径")
    args = parser.parse_args()

    print("[*] 时间戳篡改检测 Agent（MITRE T1070.006）")
    print("[*] 比较 $STANDARD_INFORMATION 与 $FILE_NAME 时间戳")

    if not args.mft_csv:
        print("\n[演示] 使用方法：")
        print("  1. 提取 MFT：ftkimager /path/to/image mft_output")
        print("  2. 解析 MFT：analyzeMFT.py -f $MFT -o mft.csv")
        print("  3. 检测：python agent.py mft.csv [--os-install 2022-01-15]")
        print("\n  检测的指标：")
        for name, desc in TIMESTOMP_INDICATORS.items():
            print(f"    - {name}: {desc}")
        print(json.dumps({"demo": True, "indicators": len(TIMESTOMP_INDICATORS)}, indent=2))
        sys.exit(0)

    os_date = None
    if args.os_install:
        try:
            os_date = datetime.datetime.strptime(args.os_install, "%Y-%m-%d")
        except ValueError:
            print(f"[!] 无效的日期格式：{args.os_install}")

    entries = parse_mft_csv(args.mft_csv)
    if isinstance(entries, dict) and "error" in entries:
        print(f"[!] {entries['error']}")
        sys.exit(1)

    findings = detect_timestomping(entries, os_date)
    if args.high_only:
        findings = [f for f in findings if f.get("confidence") == "HIGH"]

    report = generate_report(entries, findings)
    print(f"[*] 已分析 MFT 条目数：{report['total_mft_entries']}")
    print(f"[*] 时间戳篡改发现数：{report['total_findings']}")
    print(f"    高置信度：{report['high_confidence']}")
    print(f"    中置信度：{report['medium_confidence']}")

    for f in findings[:20]:
        print(f"  [{f['confidence']}] {f['filename']}")
        for desc in f["descriptions"]:
            print(f"    - {desc}")

    if args.output:
        full_report = {"summary": report, "findings": findings}
        with open(args.output, "w") as f:
            json.dump(full_report, f, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

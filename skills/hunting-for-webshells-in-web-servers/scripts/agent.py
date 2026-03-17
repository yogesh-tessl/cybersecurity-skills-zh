#!/usr/bin/env python3
"""Webshell 检测 Agent - 扫描 Web 服务器目录中的 Webshell 指标。"""

import json
import math
import os
import re
import logging
import argparse
from datetime import datetime, timedelta
from collections import Counter

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

WEB_EXTENSIONS = {".php", ".phtml", ".php5", ".php7", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".py", ".pl", ".cfm"}

PHP_PATTERNS = [
    (r"\beval\s*\(", "eval() 代码执行", "critical"),
    (r"\bbase64_decode\s*\(", "base64_decode() 混淆", "high"),
    (r"\bsystem\s*\(", "system() 命令执行", "critical"),
    (r"\bpassthru\s*\(", "passthru() 命令执行", "critical"),
    (r"\bshell_exec\s*\(", "shell_exec() 命令执行", "critical"),
    (r"\bexec\s*\(", "exec() 命令执行", "high"),
    (r"\bproc_open\s*\(", "proc_open() 进程派生", "critical"),
    (r"\bpopen\s*\(", "popen() 管道执行", "high"),
    (r"\bstr_rot13\s*\(", "str_rot13() 混淆", "medium"),
    (r"\bgzinflate\s*\(", "gzinflate() 解压混淆", "high"),
    (r"\bpreg_replace\s*\(.*/e", "preg_replace /e 代码执行", "critical"),
    (r"\bassert\s*\(", "assert() 代码执行", "high"),
    (r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[", "直接访问超全局变量", "medium"),
    (r"\bcreate_function\s*\(", "create_function() 动态代码", "high"),
    (r"\bReflectionFunction\b", "ReflectionFunction 动态调用", "high"),
]

JSP_PATTERNS = [
    (r"Runtime\.getRuntime\(\)\.exec\(", "Runtime.exec() 命令执行", "critical"),
    (r"ProcessBuilder\b", "ProcessBuilder 命令执行", "critical"),
    (r"Class\.forName\s*\(", "Class.forName() 动态加载", "high"),
]

ASP_PATTERNS = [
    (r"Server\.CreateObject\s*\(", "CreateObject 实例化", "high"),
    (r"WScript\.Shell", "WScript.Shell 执行", "critical"),
    (r"Scripting\.FileSystemObject", "FileSystemObject 访问", "high"),
    (r"Execute\s*\(", "Execute() 动态代码", "critical"),
]


def calculate_entropy(data):
    """计算文件内容的香农熵。"""
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def get_patterns_for_ext(ext):
    """根据文件扩展名返回对应的匹配模式。"""
    ext = ext.lower()
    patterns = []
    if ext in (".php", ".phtml", ".php5", ".php7"):
        patterns.extend(PHP_PATTERNS)
    elif ext in (".jsp", ".jspx"):
        patterns.extend(JSP_PATTERNS)
    elif ext in (".asp", ".aspx"):
        patterns.extend(ASP_PATTERNS)
    return patterns


def scan_file(filepath, entropy_threshold=5.5):
    """扫描单个文件的 Webshell 指标。"""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except (OSError, PermissionError) as e:
        return {"file": filepath, "error": str(e)}

    stat = os.stat(filepath)
    ext = os.path.splitext(filepath)[1].lower()
    entropy = calculate_entropy(content)
    matched_patterns = []

    for pattern, description, severity in get_patterns_for_ext(ext):
        if re.search(pattern, content, re.IGNORECASE):
            matched_patterns.append({"pattern": description, "severity": severity})

    long_strings = len(re.findall(r'["\'][^"\']{500,}["\']', content))
    has_hex_encoding = bool(re.search(r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){10,}", content))
    line_count = content.count("\n") + 1
    avg_line_length = len(content) / max(line_count, 1)

    risk_score = 0
    if entropy > entropy_threshold:
        risk_score += 30
    if matched_patterns:
        risk_score += min(len(matched_patterns) * 15, 50)
    if long_strings > 0:
        risk_score += 10
    if has_hex_encoding:
        risk_score += 15
    if avg_line_length > 500:
        risk_score += 10

    if risk_score >= 50:
        verdict = "MALICIOUS"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    return {
        "file": filepath,
        "size": stat.st_size,
        "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "entropy": round(entropy, 3),
        "patterns_matched": matched_patterns,
        "long_strings": long_strings,
        "hex_encoding": has_hex_encoding,
        "avg_line_length": round(avg_line_length, 1),
        "risk_score": risk_score,
        "verdict": verdict,
    }


def scan_directory(webroot, entropy_threshold=5.5, max_age_days=30):
    """扫描 Web 目录中的 Webshell 文件。"""
    results = []
    cutoff = datetime.now() - timedelta(days=max_age_days)

    for root, _dirs, files in os.walk(webroot):
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext not in WEB_EXTENSIONS:
                continue
            filepath = os.path.join(root, fname)
            result = scan_file(filepath, entropy_threshold)
            if "error" not in result:
                results.append(result)

    recently_modified = [
        r for r in results
        if datetime.fromisoformat(r["modified"]) > cutoff
    ]
    logger.info(
        "已扫描 %d 个文件，%d 个近期修改（<%d 天）",
        len(results), len(recently_modified), max_age_days,
    )
    return results


def generate_report(scan_results):
    """生成 Webshell 检测报告。"""
    malicious = [r for r in scan_results if r["verdict"] == "MALICIOUS"]
    suspicious = [r for r in scan_results if r["verdict"] == "SUSPICIOUS"]
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_files_scanned": len(scan_results),
        "malicious_count": len(malicious),
        "suspicious_count": len(suspicious),
        "clean_count": len(scan_results) - len(malicious) - len(suspicious),
        "malicious_files": malicious,
        "suspicious_files": suspicious,
    }
    print(f"WEBSHELL 报告：共扫描 {len(scan_results)} 个文件，{len(malicious)} 个恶意，{len(suspicious)} 个可疑")
    return report


def main():
    parser = argparse.ArgumentParser(description="Webshell 检测 Agent")
    parser.add_argument("--webroot", required=True, help="要扫描的 Web 服务器文档根目录")
    parser.add_argument("--entropy-threshold", type=float, default=5.5)
    parser.add_argument("--max-age-days", type=int, default=30)
    parser.add_argument("--output", default="webshell_report.json")
    args = parser.parse_args()

    results = scan_directory(args.webroot, args.entropy_threshold, args.max_age_days)
    report = generate_report(results)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

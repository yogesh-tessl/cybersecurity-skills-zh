#!/usr/bin/env python3
"""SQL 注入 WAF 日志分析 Agent — 从 ModSecurity 和 WAF 日志中检测 SQLi 攻击。"""

import json
import re
import os
import logging
import argparse
from datetime import datetime
from collections import defaultdict

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

SQLI_PATTERNS = [
    (r"(?i)\bUNION\s+(?:ALL\s+)?SELECT\b", "UNION 联合查询型", "critical"),
    (r"(?i)\bOR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", "恒真式 (OR 1=1)", "high"),
    (r"(?i)\bAND\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", "恒真式 (AND 1=1)", "high"),
    (r"(?i)\bSLEEP\s*\(\s*\d+\s*\)", "时间盲注 (SLEEP)", "critical"),
    (r"(?i)\bBENCHMARK\s*\(", "时间盲注 (BENCHMARK)", "critical"),
    (r"(?i)\bWAITFOR\s+DELAY\b", "时间盲注 (WAITFOR)", "critical"),
    (r"(?i)['\"]\s*;\s*(?:DROP|DELETE|UPDATE|INSERT)\b", "堆叠查询型", "critical"),
    (r"(?i)\bINFORMATION_SCHEMA\b", "信息架构枚举", "high"),
    (r"(?i)\bLOAD_FILE\s*\(", "文件读取 (LOAD_FILE)", "critical"),
    (r"(?i)\bINTO\s+(?:OUT|DUMP)FILE\b", "文件写入 (INTO OUTFILE)", "critical"),
    (r"(?i)\bCONCAT\s*\(.*\bSELECT\b", "CONCAT 嵌套 SELECT", "high"),
    (r"(?i)\bGROUP_CONCAT\s*\(", "数据提取 (GROUP_CONCAT)", "high"),
    (r"(?i)\bEXTRACTVALUE\s*\(", "报错注入 (EXTRACTVALUE)", "high"),
    (r"(?i)\bUPDATEXML\s*\(", "报错注入 (UPDATEXML)", "high"),
    (r"(?i)(?:--|#|/\*)\s*$", "注释终止符", "medium"),
    (r"(?i)\bCHAR\s*\(\s*\d+(?:\s*,\s*\d+)*\s*\)", "CHAR() 编码绕过", "medium"),
    (r"(?i)0x[0-9a-f]{6,}", "十六进制编码绕过", "medium"),
]

MODSEC_RULE_MAP = {
    "942100": "通过 libinjection 检测 SQL 注入",
    "942110": "SQL 注入（常见关键字）",
    "942120": "SQL 注入运算符",
    "942130": "SQL 注入恒真式",
    "942140": "SQL 注入（数据库名）",
    "942150": "SQL 注入（函数）",
    "942160": "SQL 盲注测试（sleep/benchmark）",
    "942170": "SQL 注入（UNION 联合查询）",
    "942180": "SQL 注入绕过（基本认证）",
    "942190": "SQL 注入（MSSQL exec）",
    "942200": "SQL 注入（MySQL 注释/空格混淆）",
    "942210": "SQL 注入（链式）",
    "942220": "SQL 注入（整数溢出）",
    "942230": "SQL 注入（条件型）",
    "942240": "SQL 注入（MySQL 字符集切换）",
    "942250": "SQL 注入（MATCH AGAINST）",
    "942260": "SQL 注入绕过（基本认证 2）",
    "942270": "SQL 注入（常见数据库名）",
    "942280": "SQL 注入（pg_sleep/waitfor）",
    "942290": "SQL 注入（MongoDB）",
}


def parse_modsecurity_audit_log(log_file):
    """解析 ModSecurity 审计日志格式。"""
    entries = []
    current_entry = {}
    current_section = None

    with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip()
            if line.startswith("--") and line.endswith("-A--"):
                if current_entry:
                    entries.append(current_entry)
                current_entry = {"id": line.strip("-A-").strip("-"), "sections": {}}
                current_section = "A"
            elif line.startswith("--") and re.match(r"--\w+-[A-Z]--$", line):
                current_section = line[-3]
            elif current_section:
                current_entry.setdefault("sections", {})
                current_entry["sections"].setdefault(current_section, [])
                current_entry["sections"][current_section].append(line)

    if current_entry:
        entries.append(current_entry)
    logger.info("已解析 %d 条 ModSecurity 审计日志记录", len(entries))
    return entries


def parse_json_waf_log(log_file):
    """解析 JSON 格式 WAF 日志（AWS WAF、Cloudflare）。"""
    entries = []
    with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                entries.append(entry)
            except json.JSONDecodeError:
                continue
    logger.info("已解析 %d 条 JSON WAF 日志记录", len(entries))
    return entries


def classify_sqli(payload):
    """从载荷字符串中分类 SQL 注入类型和严重级别。"""
    matches = []
    for pattern, attack_type, severity in SQLI_PATTERNS:
        if re.search(pattern, payload):
            matches.append({"type": attack_type, "severity": severity})
    return matches


def analyze_modsecurity_entries(entries):
    """分析已解析的 ModSecurity 记录中的 SQLi 攻击。"""
    findings = []
    for entry in entries:
        sections = entry.get("sections", {})
        request_lines = sections.get("B", [])
        header_lines = sections.get("H", [])

        request_uri = ""
        source_ip = ""
        rule_ids = []

        if request_lines:
            first_line = request_lines[0]
            parts = first_line.split(" ")
            if len(parts) >= 2:
                request_uri = parts[1]

        for line in header_lines:
            m = re.search(r"id\s*\"(\d+)\"", line)
            if m:
                rule_ids.append(m.group(1))
            m = re.search(r"Remote-Addr:\s*(\S+)", line)
            if m:
                source_ip = m.group(1)

        sqli_rules = [rid for rid in rule_ids if rid in MODSEC_RULE_MAP]
        if sqli_rules:
            sqli_classes = classify_sqli(request_uri)
            findings.append({
                "source_ip": source_ip,
                "request_uri": request_uri[:500],
                "rules_triggered": [{"id": r, "desc": MODSEC_RULE_MAP.get(r, "未知")} for r in sqli_rules],
                "sqli_classification": sqli_classes if sqli_classes else [{"type": "WAF 规则匹配", "severity": "high"}],
                "severity": "critical" if any(c["severity"] == "critical" for c in sqli_classes) else "high",
            })
    return findings


def analyze_json_waf_entries(entries):
    """分析 JSON WAF 日志记录中的 SQLi 模式。"""
    findings = []
    for entry in entries:
        uri = entry.get("httpRequest", {}).get("uri", "") or entry.get("ClientRequestURI", "")
        args = entry.get("httpRequest", {}).get("args", "") or entry.get("queryString", "")
        source_ip = entry.get("httpRequest", {}).get("clientIp", "") or entry.get("ClientIP", "")
        action = entry.get("action", "") or entry.get("Action", "")

        payload = f"{uri}?{args}" if args else uri
        sqli_classes = classify_sqli(payload)

        if sqli_classes:
            findings.append({
                "source_ip": source_ip,
                "request_uri": payload[:500],
                "action": action,
                "sqli_classification": sqli_classes,
                "severity": max((c["severity"] for c in sqli_classes), key=lambda s: {"critical": 3, "high": 2, "medium": 1}.get(s, 0)),
            })
    return findings


def correlate_campaigns(findings, time_window_sec=300, min_requests=5):
    """通过来源 IP 聚类识别 SQLi 攻击活动。"""
    ip_groups = defaultdict(list)
    for f in findings:
        ip_groups[f["source_ip"]].append(f)

    campaigns = []
    for ip, group in ip_groups.items():
        if len(group) >= min_requests:
            attack_types = set()
            for f in group:
                for c in f.get("sqli_classification", []):
                    attack_types.add(c["type"])
            campaigns.append({
                "source_ip": ip,
                "request_count": len(group),
                "attack_types": list(attack_types),
                "severity": "critical" if len(attack_types) > 2 else "high",
                "classification": "自动化工具" if len(group) > 20 else "手动攻击",
            })
            logger.warning("发现 SQLi 攻击活动：%s（%d 次请求，%d 种攻击类型）", ip, len(group), len(attack_types))
    return campaigns


def generate_report(findings, campaigns):
    """生成 SQLi 检测报告。"""
    critical = [f for f in findings if f.get("severity") == "critical"]
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_sqli_events": len(findings),
        "critical_events": len(critical),
        "unique_sources": len(set(f["source_ip"] for f in findings if f.get("source_ip"))),
        "campaigns_detected": len(campaigns),
        "campaigns": campaigns,
        "top_findings": findings[:100],
    }
    print(f"SQLi 报告：{len(findings)} 个事件，{len(campaigns)} 个活动，{len(critical)} 个严重事件")
    return report


def main():
    parser = argparse.ArgumentParser(description="SQL 注入 WAF 日志分析 Agent")
    parser.add_argument("--log-file", required=True, help="WAF 日志文件路径")
    parser.add_argument("--format", choices=["modsecurity", "json"], default="modsecurity")
    parser.add_argument("--output", default="sqli_report.json")
    args = parser.parse_args()

    if args.format == "modsecurity":
        entries = parse_modsecurity_audit_log(args.log_file)
        findings = analyze_modsecurity_entries(entries)
    else:
        entries = parse_json_waf_log(args.log_file)
        findings = analyze_json_waf_entries(entries)

    campaigns = correlate_campaigns(findings)
    report = generate_report(findings, campaigns)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

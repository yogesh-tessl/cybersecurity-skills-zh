#!/usr/bin/env python3
"""Web 服务器日志入侵分析器 - 检测访问日志中的 SQLi、LFI、XSS 及扫描器活动。"""

import re
import json
import logging
import argparse
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

COMBINED_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) (?P<proto>[^"]*)" '
    r'(?P<status>\d+) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

SQLI_PATTERNS = [
    (r"(?i)(union\s+(all\s+)?select)", "UNION SELECT 注入"),
    (r"(?i)(or\s+1\s*=\s*1)", "OR 1=1 恒真式"),
    (r"(?i)('\s*or\s*')", "字符串型 OR 注入"),
    (r"(?i)(;\s*drop\s+table)", "DROP TABLE 注入"),
    (r"(?i)(sleep\s*\(\d+\))", "基于时间的盲注（SLEEP）"),
    (r"(?i)(benchmark\s*\(\d+)", "基于时间的盲注（BENCHMARK）"),
    (r"(?i)(0x[0-9a-f]{8,})", "十六进制编码载荷"),
    (r"(?i)(concat\s*\(|group_concat)", "数据提取函数"),
    (r"(?i)(information_schema)", "数据库结构枚举"),
    (r"(?i)(load_file\s*\(|into\s+outfile)", "通过 SQL 读写文件"),
]

LFI_PATTERNS = [
    (r"(\.\./){2,}", "目录遍历"),
    (r"(?i)(/etc/passwd|/etc/shadow)", "Linux 密码文件访问"),
    (r"(?i)(/proc/self|/proc/version)", "Proc 文件系统访问"),
    (r"(?i)(php://filter|php://input|data://)", "PHP 流包装器"),
    (r"(?i)(c:\\windows|c:/windows)", "Windows 路径遍历"),
    (r"(%00|%2500)", "空字节注入"),
]

XSS_PATTERNS = [
    (r"(?i)(<script[^>]*>)", "Script 标签注入"),
    (r"(?i)(javascript\s*:)", "JavaScript URI"),
    (r"(?i)(onerror\s*=|onload\s*=|onmouseover\s*=)", "事件处理器注入"),
    (r"(?i)(alert\s*\(|prompt\s*\(|confirm\s*\()", "JS 对话框函数"),
]

SCANNER_UA_PATTERNS = [
    (r"(?i)nikto", "Nikto 扫描器"),
    (r"(?i)sqlmap", "sqlmap 注入工具"),
    (r"(?i)dirbuster", "DirBuster 目录扫描器"),
    (r"(?i)gobuster", "Gobuster 目录扫描器"),
    (r"(?i)wfuzz", "Wfuzz Web 模糊器"),
    (r"(?i)nmap", "Nmap 脚本引擎"),
    (r"(?i)masscan", "Masscan 端口扫描器"),
    (r"(?i)zgrab", "ZGrab 扫描器"),
    (r"(?i)(python-requests|python-urllib|go-http-client)", "脚本化 HTTP 客户端"),
]


def parse_log_line(line):
    """解析单行 Combined Log Format 日志。"""
    match = COMBINED_LOG_PATTERN.match(line.strip())
    if not match:
        return None
    d = match.groupdict()
    d["size"] = int(d["size"]) if d["size"] != "-" else 0
    d["status"] = int(d["status"])
    return d


def parse_log_file(log_path):
    """从 Web 服务器访问日志解析所有条目。"""
    entries = []
    with open(log_path, "r", errors="ignore") as f:
        for line in f:
            entry = parse_log_line(line)
            if entry:
                entries.append(entry)
    logger.info("从 %s 解析了 %d 条日志", log_path, len(entries))
    return entries


def detect_attacks(entries):
    """扫描日志条目中的攻击签名。"""
    findings = []
    for entry in entries:
        uri = entry["uri"]
        ua = entry["ua"]
        entry_findings = []
        for pattern, desc in SQLI_PATTERNS:
            if re.search(pattern, uri):
                entry_findings.append({"type": "SQLi", "pattern": desc, "severity": "critical"})
        for pattern, desc in LFI_PATTERNS:
            if re.search(pattern, uri):
                entry_findings.append({"type": "LFI", "pattern": desc, "severity": "high"})
        for pattern, desc in XSS_PATTERNS:
            if re.search(pattern, uri):
                entry_findings.append({"type": "XSS", "pattern": desc, "severity": "high"})
        for pattern, desc in SCANNER_UA_PATTERNS:
            if re.search(pattern, ua):
                entry_findings.append({"type": "Scanner", "pattern": desc, "severity": "medium"})
        if entry_findings:
            findings.append({
                "ip": entry["ip"],
                "timestamp": entry["time"],
                "method": entry["method"],
                "uri": entry["uri"][:200],
                "status": entry["status"],
                "user_agent": entry["ua"][:150],
                "attacks": entry_findings,
            })
    logger.info("检测到 %d 个可疑请求", len(findings))
    return findings


def detect_brute_force(entries, threshold=50, endpoint_patterns=None):
    """通过 IP 频率检测暴力破解登录尝试。"""
    if endpoint_patterns is None:
        endpoint_patterns = ["/login", "/wp-login", "/admin/login", "/api/auth", "/signin"]
    ip_post_counts = defaultdict(int)
    for entry in entries:
        if entry["method"] == "POST":
            if any(ep in entry["uri"].lower() for ep in endpoint_patterns):
                ip_post_counts[entry["ip"]] += 1
    brute_force = []
    for ip, count in ip_post_counts.items():
        if count >= threshold:
            brute_force.append({"ip": ip, "post_count": count, "severity": "high"})
            logger.warning("暴力破解：%s 向登录端点发送了 %d 次 POST 请求", ip, count)
    return brute_force


def enrich_with_geoip(findings, geoip_db_path):
    """使用 GeoIP 位置数据富化发现结果。"""
    try:
        import geoip2.database
        reader = geoip2.database.Reader(geoip_db_path)
        for finding in findings:
            try:
                response = reader.city(finding["ip"])
                finding["geo"] = {
                    "country": response.country.name,
                    "city": response.city.name,
                    "latitude": response.location.latitude,
                    "longitude": response.location.longitude,
                }
            except Exception:
                finding["geo"] = None
        reader.close()
    except ImportError:
        logger.warning("未安装 geoip2，跳过 GeoIP 富化")
    return findings


def summarize_attackers(findings):
    """按源 IP 聚合发现结果以进行攻击者画像分析。"""
    ip_summary = defaultdict(lambda: {"attacks": defaultdict(int), "total": 0, "uris": set()})
    for f in findings:
        ip = f["ip"]
        ip_summary[ip]["total"] += 1
        ip_summary[ip]["uris"].add(f["uri"][:100])
        for attack in f["attacks"]:
            ip_summary[ip]["attacks"][attack["type"]] += 1
    result = []
    for ip, data in sorted(ip_summary.items(), key=lambda x: x[1]["total"], reverse=True):
        result.append({
            "ip": ip,
            "total_hits": data["total"],
            "attack_types": dict(data["attacks"]),
            "unique_uris": len(data["uris"]),
        })
    return result[:50]


def generate_report(entries, findings, brute_force, attacker_summary):
    """生成 Web 入侵检测报告。"""
    attack_counts = defaultdict(int)
    for f in findings:
        for a in f["attacks"]:
            attack_counts[a["type"]] += 1
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_log_entries": len(entries),
        "suspicious_requests": len(findings),
        "brute_force_sources": len(brute_force),
        "attack_breakdown": dict(attack_counts),
        "top_attackers": attacker_summary[:20],
        "brute_force_details": brute_force,
        "sample_findings": findings[:30],
    }
    print(f"WEB 日志分析：{len(findings)} 个可疑请求，{len(brute_force)} 个暴力破解来源")
    return report


def main():
    parser = argparse.ArgumentParser(description="Web 服务器日志入侵分析器")
    parser.add_argument("--log-file", required=True, help="访问日志文件路径")
    parser.add_argument("--geoip-db", help="GeoLite2-City.mmdb 文件路径")
    parser.add_argument("--brute-threshold", type=int, default=50)
    parser.add_argument("--output", default="web_intrusion_report.json")
    args = parser.parse_args()

    entries = parse_log_file(args.log_file)
    findings = detect_attacks(entries)
    brute_force = detect_brute_force(entries, args.brute_threshold)
    if args.geoip_db:
        findings = enrich_with_geoip(findings, args.geoip_db)
    attacker_summary = summarize_attackers(findings)
    report = generate_report(entries, findings, brute_force, attacker_summary)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

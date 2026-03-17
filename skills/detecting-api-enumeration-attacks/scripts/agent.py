#!/usr/bin/env python3
"""API枚举攻击检测代理。"""

import json
import sys
import argparse
import re
from datetime import datetime
from collections import defaultdict

try:
    import requests
except ImportError:
    print("请安装: pip install requests")
    sys.exit(1)


ENUMERATION_PATTERNS = [
    re.compile(r"/api/v\d+/users/\d+", re.IGNORECASE),
    re.compile(r"/api/v\d+/accounts/[a-f0-9-]+", re.IGNORECASE),
    re.compile(r"/api/v\d+/orders/\d+", re.IGNORECASE),
    re.compile(r"/graphql.*introspection", re.IGNORECASE),
    re.compile(r"/(admin|internal|debug|swagger|api-docs)", re.IGNORECASE),
]

SEQUENTIAL_THRESHOLD = 10
RATE_THRESHOLD = 50


def parse_access_log(log_path):
    """解析NGINX/Apache组合日志格式中的API请求。"""
    log_pattern = re.compile(
        r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) \d+'
    )
    entries = []
    with open(log_path, "r") as f:
        for line in f:
            m = log_pattern.match(line)
            if m:
                entries.append({
                    "ip": m.group(1),
                    "timestamp": m.group(2),
                    "method": m.group(3),
                    "path": m.group(4),
                    "status": int(m.group(5)),
                })
    return entries


def detect_sequential_ids(entries):
    """检测API路径中的顺序ID枚举。"""
    id_pattern = re.compile(r"/(\d+)(?:/|$|\?)")
    ip_sequences = defaultdict(list)
    for entry in entries:
        m = id_pattern.search(entry["path"])
        if m:
            ip_sequences[entry["ip"]].append(int(m.group(1)))

    findings = []
    for ip, ids in ip_sequences.items():
        if len(ids) < SEQUENTIAL_THRESHOLD:
            continue
        sorted_ids = sorted(ids)
        sequential_count = sum(1 for i in range(1, len(sorted_ids))
                               if sorted_ids[i] - sorted_ids[i-1] == 1)
        if sequential_count >= SEQUENTIAL_THRESHOLD:
            findings.append({
                "ip": ip,
                "issue": f"检测到顺序ID枚举（{sequential_count}个顺序ID）",
                "severity": "HIGH",
                "sample_ids": sorted_ids[:20],
                "total_requests": len(ids),
            })
    return findings


def detect_rate_anomalies(entries, window_seconds=60):
    """检测每个IP对API端点的异常请求速率。"""
    ip_counts = defaultdict(int)
    ip_404s = defaultdict(int)
    ip_401s = defaultdict(int)
    for entry in entries:
        if "/api/" in entry["path"]:
            ip_counts[entry["ip"]] += 1
            if entry["status"] == 404:
                ip_404s[entry["ip"]] += 1
            elif entry["status"] == 401:
                ip_401s[entry["ip"]] += 1

    findings = []
    for ip, count in ip_counts.items():
        if count > RATE_THRESHOLD:
            findings.append({
                "ip": ip,
                "issue": f"API请求速率过高（{count}个请求）",
                "severity": "MEDIUM",
                "total_requests": count,
                "404_count": ip_404s.get(ip, 0),
                "401_count": ip_401s.get(ip, 0),
            })
        if ip_404s.get(ip, 0) > 20:
            findings.append({
                "ip": ip,
                "issue": f"API上404过多（{ip_404s[ip]}个未找到响应）",
                "severity": "HIGH",
                "detail": "可能的端点发现/模糊测试",
            })
    return findings


def detect_path_enumeration(entries):
    """检测API路径/端点枚举模式。"""
    ip_paths = defaultdict(set)
    for entry in entries:
        ip_paths[entry["ip"]].add(entry["path"].split("?")[0])

    findings = []
    for ip, paths in ip_paths.items():
        for pattern in ENUMERATION_PATTERNS:
            matched = [p for p in paths if pattern.search(p)]
            if len(matched) > 5:
                findings.append({
                    "ip": ip,
                    "issue": f"路径枚举模式: {pattern.pattern}",
                    "severity": "HIGH",
                    "matched_paths": len(matched),
                    "samples": list(matched)[:5],
                })
    return findings


def query_waf_logs(waf_url, api_key, hours=24):
    """查询WAF API获取已拦截的枚举尝试。"""
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        resp = requests.get(f"{waf_url}/api/v1/events",
                            params={"hours": hours, "rule_category": "api-abuse"},
                            headers=headers, timeout=15)
        resp.raise_for_status()
        return resp.json().get("events", [])
    except Exception as e:
        return [{"error": str(e)}]


def run_audit(args):
    """执行API枚举检测审计。"""
    print(f"\n{'='*60}")
    print(f"  API枚举攻击检测")
    print(f"  生成时间: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.log_file:
        entries = parse_access_log(args.log_file)
        report["total_log_entries"] = len(entries)
        print(f"从 {args.log_file} 解析了 {len(entries)} 条日志\n")

        seq_findings = detect_sequential_ids(entries)
        report["sequential_id_findings"] = seq_findings
        print(f"--- 顺序ID枚举（{len(seq_findings)}个发现）---")
        for f in seq_findings[:10]:
            print(f"  [{f['severity']}] {f['ip']}: {f['issue']}")

        rate_findings = detect_rate_anomalies(entries)
        report["rate_findings"] = rate_findings
        print(f"\n--- 速率异常（{len(rate_findings)}个发现）---")
        for f in rate_findings[:10]:
            print(f"  [{f['severity']}] {f['ip']}: {f['issue']}")

        path_findings = detect_path_enumeration(entries)
        report["path_findings"] = path_findings
        print(f"\n--- 路径枚举（{len(path_findings)}个发现）---")
        for f in path_findings[:10]:
            print(f"  [{f['severity']}] {f['ip']}: {f['issue']}")

    return report


def main():
    parser = argparse.ArgumentParser(description="API枚举检测代理")
    parser.add_argument("--log-file", help="要分析的访问日志文件")
    parser.add_argument("--waf-url", help="用于事件查询的WAF API URL")
    parser.add_argument("--waf-key", help="WAF API密钥")
    parser.add_argument("--output", help="将报告保存为JSON文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存到 {args.output}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""DNS 持久化狩猎 Agent——检测 DNS 劫持、悬空 CNAME 和未授权区域变更。"""

import json
import argparse
import logging
import requests
import subprocess
import socket
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DANGLING_CNAME_SERVICES = [
    "s3.amazonaws.com", "cloudfront.net", "azurewebsites.net", "herokuapp.com",
    "github.io", "pantheonsite.io", "readme.io", "surge.sh",
    "unbouncepages.com", "wordpress.com", "shopify.com",
]


def query_securitytrails(domain, api_key):
    """通过 SecurityTrails API 查询被动 DNS 历史记录。"""
    headers = {"APIKEY": api_key, "Content-Type": "application/json"}
    url = f"https://api.securitytrails.com/v1/history/{domain}/dns/a"
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json()


def get_subdomains(domain, api_key):
    """通过 SecurityTrails API 枚举子域名。"""
    headers = {"APIKEY": api_key}
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    return [f"{sub}.{domain}" for sub in data.get("subdomains", [])]


def resolve_record(hostname, record_type="A"):
    """使用 dig 命令解析 DNS 记录。"""
    cmd = ["dig", "+short", record_type, hostname]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    return [line.strip() for line in result.stdout.strip().split("\n") if line.strip()]


def detect_dangling_cnames(subdomains):
    """检测指向已停用服务的 CNAME 记录（子域名接管风险）。"""
    findings = []
    for subdomain in subdomains:
        cname_records = resolve_record(subdomain, "CNAME")
        for cname in cname_records:
            for service in DANGLING_CNAME_SERVICES:
                if cname.rstrip(".").endswith(service):
                    a_records = resolve_record(cname, "A")
                    if not a_records:
                        findings.append({
                            "subdomain": subdomain, "cname": cname.rstrip("."),
                            "service": service, "resolves": False,
                            "severity": "critical",
                            "issue": "悬空 CNAME——可能被子域名接管",
                            "mitre": "T1584.001",
                        })
    return findings


def detect_wildcard_abuse(domain):
    """检查解析所有子域名的通配符 DNS 记录。"""
    findings = []
    random_sub = f"randomtestxyz123.{domain}"
    results = resolve_record(random_sub, "A")
    if results:
        findings.append({
            "domain": domain, "wildcard_target": results,
            "severity": "high",
            "issue": "检测到通配符 DNS 记录——所有子域名均可解析",
            "detail": f"随机子域名 {random_sub} 解析至 {results}",
        })
    return findings


def check_ns_delegation(domain):
    """验证 NS 记录是否未被修改为指向未授权服务器。"""
    findings = []
    ns_records = resolve_record(domain, "NS")
    known_providers = ["awsdns", "azure-dns", "cloudflare", "google", "route53", "ns1."]
    for ns in ns_records:
        ns_lower = ns.lower().rstrip(".")
        is_known = any(provider in ns_lower for provider in known_providers)
        if not is_known:
            findings.append({
                "domain": domain, "nameserver": ns_lower,
                "severity": "high",
                "issue": "NS 记录指向未识别的名称服务器",
                "recommendation": "验证此名称服务器是否为该域名的授权服务器",
            })
    return findings


def analyze_dns_history(domain, api_key):
    """分析历史 DNS 变更，寻找劫持迹象。"""
    findings = []
    try:
        history = query_securitytrails(domain, api_key)
        records = history.get("records", [])
        if len(records) >= 2:
            for i in range(1, len(records)):
                prev_ips = set(v.get("ip", "") for v in records[i - 1].get("values", []))
                curr_ips = set(v.get("ip", "") for v in records[i].get("values", []))
                changed = curr_ips - prev_ips
                if changed:
                    findings.append({
                        "domain": domain,
                        "first_seen": records[i].get("first_seen", ""),
                        "new_ips": list(changed),
                        "severity": "medium",
                        "issue": f"DNS A 记录已变更：新增 {changed}",
                    })
    except requests.RequestException as e:
        logger.warning("SecurityTrails 查询失败：%s", e)
    return findings


def generate_report(domain, dangling, wildcard, ns_findings, history_findings):
    all_findings = dangling + wildcard + ns_findings + history_findings
    critical = sum(1 for f in all_findings if f.get("severity") == "critical")
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "target_domain": domain,
        "dangling_cnames": dangling,
        "wildcard_abuse": wildcard,
        "ns_delegation_issues": ns_findings,
        "historical_anomalies": history_findings,
        "total_findings": len(all_findings),
        "critical_findings": critical,
        "risk_level": "critical" if critical > 0 else "high" if all_findings else "low",
    }


def main():
    parser = argparse.ArgumentParser(description="DNS 持久化狩猎 Agent")
    parser.add_argument("--domain", required=True, help="目标狩猎域名")
    parser.add_argument("--api-key", required=True, help="SecurityTrails API 密钥")
    parser.add_argument("--output", default="dns_persistence_report.json")
    args = parser.parse_args()

    subdomains = get_subdomains(args.domain, args.api_key)
    logger.info("已发现 %s 的 %d 个子域名", args.domain, len(subdomains))
    dangling = detect_dangling_cnames(subdomains[:200])
    wildcard = detect_wildcard_abuse(args.domain)
    ns_findings = check_ns_delegation(args.domain)
    history_findings = analyze_dns_history(args.domain, args.api_key)
    report = generate_report(args.domain, dangling, wildcard, ns_findings, history_findings)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("DNS 狩猎：%s - %d 个发现（%d 个严重），已检查 %d 个子域名",
                args.domain, report["total_findings"], report["critical_findings"], len(subdomains))
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()

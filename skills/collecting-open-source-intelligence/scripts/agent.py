#!/usr/bin/env python3
# 仅用于授权渗透测试和实验室环境
"""OSINT 收集 Agent - 使用 Shodan 和 crt.sh 收集目标的开源情报。"""

import json
import logging
import argparse
from datetime import datetime

import requests
import shodan

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def search_shodan(api_key, query, max_results=100):
    """在 Shodan 中搜索匹配查询条件的主机。"""
    api = shodan.Shodan(api_key)
    results = api.search(query, limit=max_results)
    hosts = []
    for match in results["matches"]:
        hosts.append({
            "ip": match["ip_str"],
            "port": match["port"],
            "org": match.get("org", ""),
            "os": match.get("os", ""),
            "hostnames": match.get("hostnames", []),
            "product": match.get("product", ""),
            "version": match.get("version", ""),
            "country": match.get("location", {}).get("country_name", ""),
            "ssl_subject": match.get("ssl", {}).get("cert", {}).get("subject", {}),
        })
    logger.info("Shodan 查询 '%s' 返回 %d 条结果", query, len(hosts))
    return hosts


def shodan_host_lookup(api_key, ip_address):
    """在 Shodan 中查找特定主机的详细信息。"""
    api = shodan.Shodan(api_key)
    host = api.host(ip_address)
    return {
        "ip": host["ip_str"],
        "org": host.get("org", ""),
        "os": host.get("os", ""),
        "ports": host.get("ports", []),
        "vulns": host.get("vulns", []),
        "hostnames": host.get("hostnames", []),
        "country": host.get("country_name", ""),
        "city": host.get("city", ""),
        "asn": host.get("asn", ""),
    }


def query_crtsh(domain):
    """通过 crt.sh 查询证书透明度日志，发现子域名。"""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    resp = requests.get(url, timeout=30)
    if resp.status_code != 200:
        logger.warning("crt.sh 查询 %s 失败，状态码: %d", domain, resp.status_code)
        return []
    entries = resp.json()
    subdomains = set()
    for entry in entries:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name and "*" not in name:
                subdomains.add(name)
    logger.info("crt.sh 为 %s 发现 %d 个唯一子域名", domain, len(subdomains))
    return sorted(subdomains)


def whois_lookup(domain):
    """通过 RDAP（注册数据访问协议）执行 WHOIS 查询。"""
    url = f"https://rdap.org/domain/{domain}"
    resp = requests.get(url, timeout=30)
    if resp.status_code == 200:
        data = resp.json()
        return {
            "domain": domain,
            "status": data.get("status", []),
            "nameservers": [ns.get("ldhName", "") for ns in data.get("nameservers", [])],
            "events": [
                {"action": e["eventAction"], "date": e["eventDate"]}
                for e in data.get("events", [])
            ],
        }
    return {"domain": domain, "error": resp.status_code}


def query_securitytrails(api_key, domain):
    """查询 SecurityTrails API 获取 DNS 历史记录。"""
    url = f"https://api.securitytrails.com/v1/domain/{domain}"
    headers = {"apikey": api_key}
    resp = requests.get(url, headers=headers, timeout=30)
    if resp.status_code == 200:
        data = resp.json()
        return {
            "domain": domain,
            "current_dns": data.get("current_dns", {}),
            "alexa_rank": data.get("alexa_rank"),
            "hostname": data.get("hostname"),
        }
    return {"domain": domain, "error": resp.status_code}


def search_github_exposure(query, github_token=None):
    """在 GitHub 上搜索暴露的凭据或敏感数据。"""
    headers = {"Accept": "application/vnd.github.v3+json"}
    if github_token:
        headers["Authorization"] = f"token {github_token}"
    url = "https://api.github.com/search/code"
    resp = requests.get(url, headers=headers, params={"q": query, "per_page": 20}, timeout=30)
    if resp.status_code == 200:
        items = resp.json().get("items", [])
        results = []
        for item in items:
            results.append({
                "repo": item["repository"]["full_name"],
                "path": item["path"],
                "url": item["html_url"],
            })
        logger.info("GitHub 搜索 '%s' 找到 %d 条结果", query, len(results))
        return results
    return []


def generate_osint_report(domain, subdomains, shodan_results, whois_data, github_results):
    """生成整合的 OSINT 报告。"""
    report = {
        "target": domain,
        "timestamp": datetime.utcnow().isoformat(),
        "subdomains": subdomains,
        "subdomain_count": len(subdomains),
        "shodan_hosts": shodan_results,
        "whois": whois_data,
        "github_exposure": github_results,
    }
    lines = [
        f"OSINT 报告 - {domain}",
        "=" * 40,
        f"发现子域名: {len(subdomains)} 个",
        f"Shodan 主机: {len(shodan_results)} 个",
        f"GitHub 暴露信息: {len(github_results)} 条",
    ]
    print("\n".join(lines))
    return report


def main():
    parser = argparse.ArgumentParser(description="OSINT 收集 Agent")
    parser.add_argument("--domain", required=True, help="OSINT 目标域名")
    parser.add_argument("--shodan-key", help="Shodan API 密钥")
    parser.add_argument("--shodan-query", help="自定义 Shodan 搜索查询")
    parser.add_argument("--github-token", help="GitHub 个人访问令牌")
    parser.add_argument("--output", default="osint_report.json")
    args = parser.parse_args()

    subdomains = query_crtsh(args.domain)
    whois_data = whois_lookup(args.domain)

    shodan_results = []
    if args.shodan_key:
        query = args.shodan_query or f"hostname:{args.domain}"
        shodan_results = search_shodan(args.shodan_key, query)

    github_results = []
    if args.github_token:
        github_results = search_github_exposure(
            f'"{args.domain}" password OR secret OR api_key', args.github_token
        )

    report = generate_osint_report(
        args.domain, subdomains, shodan_results, whois_data, github_results
    )
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("OSINT 报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

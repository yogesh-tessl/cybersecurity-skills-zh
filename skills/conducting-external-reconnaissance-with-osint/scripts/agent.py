#!/usr/bin/env python3
# 仅适用于授权渗透测试和实验室环境
"""外部侦察代理 — 使用被动 OSINT 映射组织攻击面。"""

import json
import logging
import argparse
from datetime import datetime

import requests
import shodan

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def enumerate_subdomains_crtsh(domain):
    """通过证书透明度日志发现子域名。"""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    resp = requests.get(url, timeout=60)
    subdomains = set()
    if resp.status_code == 200:
        for entry in resp.json():
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lower()
                if name and "*" not in name and domain in name:
                    subdomains.add(name)
    logger.info("crt.sh：%s 的 %d 个子域名", domain, len(subdomains))
    return sorted(subdomains)


def enumerate_dns_records(domain):
    """使用 DNS-over-HTTPS 查询域名的公开 DNS 记录。"""
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    records = {}
    for rtype in record_types:
        url = f"https://dns.google/resolve?name={domain}&type={rtype}"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            answers = data.get("Answer", [])
            if answers:
                records[rtype] = [a.get("data", "") for a in answers]
    logger.info("已收集 %s 的 DNS 记录：%s", domain, list(records.keys()))
    return records


def shodan_org_search(api_key, org_name, max_results=50):
    """在 Shodan 中搜索属于某组织的主机。"""
    api = shodan.Shodan(api_key)
    results = api.search(f'org:"{org_name}"', limit=max_results)
    hosts = []
    for match in results["matches"]:
        hosts.append({
            "ip": match["ip_str"],
            "port": match["port"],
            "product": match.get("product", ""),
            "version": match.get("version", ""),
            "os": match.get("os", ""),
            "hostnames": match.get("hostnames", []),
        })
    logger.info("Shodan：组织 '%s' 的 %d 个主机", org_name, len(hosts))
    return hosts


def check_email_security(domain):
    """检查 SPF、DKIM 和 DMARC 记录以评估邮件安全状况。"""
    email_security = {}
    for prefix, rtype in [("", "TXT"), ("_dmarc.", "TXT")]:
        url = f"https://dns.google/resolve?name={prefix}{domain}&type={rtype}"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            answers = resp.json().get("Answer", [])
            for a in answers:
                data = a.get("data", "")
                if "v=spf1" in data:
                    email_security["spf"] = data
                elif "v=DMARC1" in data:
                    email_security["dmarc"] = data
    email_security["spf_present"] = "spf" in email_security
    email_security["dmarc_present"] = "dmarc" in email_security
    logger.info("%s 的邮件安全：SPF=%s DMARC=%s",
                domain, email_security["spf_present"], email_security["dmarc_present"])
    return email_security


def search_breach_data(email_domain):
    """通过 Have I Been Pwned 搜索已泄露账户（需要 API 密钥）。"""
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email_domain}"
    headers = {"hibp-api-key": "PLACEHOLDER", "user-agent": "OSINT-Agent"}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            return resp.json()
    except requests.RequestException:
        pass
    return []


def check_web_technologies(domain):
    """通过 HTTP 响应标头识别 Web 技术。"""
    technologies = {}
    try:
        resp = requests.get(f"https://{domain}", timeout=10, allow_redirects=True, verify=False)
        headers = resp.headers
        tech_headers = {
            "Server": headers.get("Server", ""),
            "X-Powered-By": headers.get("X-Powered-By", ""),
            "X-AspNet-Version": headers.get("X-AspNet-Version", ""),
            "X-Generator": headers.get("X-Generator", ""),
        }
        technologies = {k: v for k, v in tech_headers.items() if v}
        technologies["status_code"] = resp.status_code
        technologies["final_url"] = resp.url
    except requests.RequestException as e:
        technologies["error"] = str(e)
    return technologies


def search_github_leaks(domain, github_token=None):
    """在 GitHub 中搜索与目标域名相关的泄露凭证。"""
    headers = {"Accept": "application/vnd.github.v3+json"}
    if github_token:
        headers["Authorization"] = f"token {github_token}"
    queries = [f'"{domain}" password', f'"{domain}" api_key', f'"{domain}" secret']
    all_results = []
    for query in queries:
        resp = requests.get(
            "https://api.github.com/search/code",
            headers=headers, params={"q": query, "per_page": 10}, timeout=15
        )
        if resp.status_code == 200:
            items = resp.json().get("items", [])
            for item in items:
                all_results.append({
                    "repo": item["repository"]["full_name"],
                    "path": item["path"],
                    "url": item["html_url"],
                    "query": query,
                })
    logger.info("GitHub：%s 的 %d 个潜在泄露", domain, len(all_results))
    return all_results


def generate_recon_report(domain, subdomains, dns, shodan_hosts, email_sec, technologies, github_leaks):
    """生成外部侦察报告。"""
    report = {
        "target": domain,
        "timestamp": datetime.utcnow().isoformat(),
        "subdomains": {"count": len(subdomains), "list": subdomains},
        "dns_records": dns,
        "shodan_hosts": {"count": len(shodan_hosts), "hosts": shodan_hosts},
        "email_security": email_sec,
        "web_technologies": technologies,
        "github_leaks": github_leaks,
    }
    print(f"侦察报告 - {domain}")
    print(f"子域名：{len(subdomains)} 个，Shodan 主机：{len(shodan_hosts)} 个，GitHub 泄露：{len(github_leaks)} 个")
    return report


def main():
    parser = argparse.ArgumentParser(description="外部侦察 OSINT 代理")
    parser.add_argument("--domain", required=True, help="目标域名")
    parser.add_argument("--org", help="用于 Shodan 搜索的组织名称")
    parser.add_argument("--shodan-key", help="Shodan API 密钥")
    parser.add_argument("--github-token", help="用于代码搜索的 GitHub Token")
    parser.add_argument("--output", default="recon_report.json")
    args = parser.parse_args()

    subdomains = enumerate_subdomains_crtsh(args.domain)
    dns = enumerate_dns_records(args.domain)
    email_sec = check_email_security(args.domain)
    technologies = check_web_technologies(args.domain)

    shodan_hosts = []
    if args.shodan_key and args.org:
        shodan_hosts = shodan_org_search(args.shodan_key, args.org)

    github_leaks = search_github_leaks(args.domain, args.github_token) if args.github_token else []

    report = generate_recon_report(
        args.domain, subdomains, dns, shodan_hosts, email_sec, technologies, github_leaks
    )
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("侦察报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

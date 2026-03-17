#!/usr/bin/env python3
"""
暗网威胁监控脚本

监控暗网来源以获取组织威胁情报：
- 通过 HIBP 和粘贴站点检测凭据泄露
- 通过 Ransomwatch 监控勒索软件泄露站点
- 监控暗网来源中的品牌提及
- 生成结构化情报报告

依赖：
    pip install requests[socks] beautifulsoup4 stix2

用法：
    python process.py --org "Acme Corp" --domains acme.com,acme.io --check-credentials
    python process.py --org "Acme Corp" --check-ransomware
    python process.py --org "Acme Corp" --full-scan --output report.json
"""

import argparse
import json
import sys
from datetime import datetime
from typing import Optional

import requests


class DarkWebMonitor:
    """监控暗网来源以获取组织威胁情报。"""

    def __init__(self, organization: str, domains: list = None, hibp_key: str = ""):
        self.organization = organization
        self.domains = domains or []
        self.hibp_key = hibp_key
        self.findings = []

    def check_credential_leaks(self) -> list:
        """通过 HIBP API 检查凭据泄露。"""
        leaks = []
        headers = {}
        if self.hibp_key:
            headers["hibp-api-key"] = self.hibp_key

        try:
            resp = requests.get(
                "https://haveibeenpwned.com/api/v3/breaches",
                headers=headers,
                timeout=30,
            )
            if resp.status_code == 200:
                breaches = resp.json()
                for domain in self.domains:
                    for breach in breaches:
                        breach_domain = breach.get("Domain", "").lower()
                        if domain.lower() in breach_domain or breach_domain in domain.lower():
                            leak = {
                                "type": "credential_leak",
                                "source": "HIBP",
                                "breach_name": breach["Name"],
                                "breach_date": breach.get("BreachDate"),
                                "data_classes": breach.get("DataClasses", []),
                                "pwn_count": breach.get("PwnCount", 0),
                                "domain": domain,
                                "is_verified": breach.get("IsVerified", False),
                                "severity": "HIGH",
                            }
                            leaks.append(leak)
                            self.findings.append(leak)
                            print(
                                f"[!] 凭据泄露：{breach['Name']} "
                                f"（{breach.get('PwnCount', 0)} 个账户）"
                            )
        except Exception as e:
            print(f"[-] HIBP 检查失败：{e}")

        return leaks

    def check_ransomware_leaks(self) -> list:
        """检查勒索软件泄露站点聚合器是否有组织提及。"""
        mentions = []
        try:
            resp = requests.get(
                "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json",
                timeout=30,
            )
            if resp.status_code == 200:
                posts = resp.json()
                org_lower = self.organization.lower()
                domain_patterns = [d.lower().split(".")[0] for d in self.domains]

                for post in posts:
                    title = post.get("post_title", "").lower()
                    if org_lower in title or any(d in title for d in domain_patterns):
                        mention = {
                            "type": "ransomware_leak",
                            "source": "ransomwatch",
                            "group": post.get("group_name", ""),
                            "title": post.get("post_title", ""),
                            "discovered": post.get("discovered", ""),
                            "url": post.get("post_url", ""),
                            "severity": "CRITICAL",
                        }
                        mentions.append(mention)
                        self.findings.append(mention)
                        print(
                            f"[!!!] 勒索软件泄露：{post.get('group_name')} - "
                            f"{post.get('post_title')}"
                        )
        except Exception as e:
            print(f"[-] Ransomwatch 检查失败：{e}")

        return mentions

    def check_breach_directory(self) -> list:
        """检查公开泄露目录中的组织数据。"""
        breaches = []
        try:
            # 检查 BreachDirectory（公开 API）
            for domain in self.domains:
                resp = requests.get(
                    f"https://breachdirectory.org/api/entries?domain={domain}",
                    timeout=30,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("result"):
                        breaches.append({
                            "type": "breach_directory",
                            "domain": domain,
                            "entries_found": len(data.get("result", [])),
                            "severity": "HIGH",
                        })
        except Exception as e:
            print(f"[-] 泄露目录检查失败：{e}")
        return breaches

    def generate_report(self) -> dict:
        """生成综合暗网监控报告。"""
        critical = [f for f in self.findings if f.get("severity") == "CRITICAL"]
        high = [f for f in self.findings if f.get("severity") == "HIGH"]
        medium = [f for f in self.findings if f.get("severity") == "MEDIUM"]

        report = {
            "report_metadata": {
                "organization": self.organization,
                "domains_monitored": self.domains,
                "report_date": datetime.utcnow().isoformat(),
                "classification": "TLP:AMBER",
            },
            "executive_summary": (
                f"针对 {self.organization} 的暗网监控发现 "
                f"{len(critical)} 个严重、{len(high)} 个高危和 "
                f"{len(medium)} 个中危发现。"
            ),
            "findings_by_severity": {
                "critical": critical,
                "high": high,
                "medium": medium,
            },
            "all_findings": self.findings,
            "recommendations": [],
        }

        if critical:
            report["recommendations"].append(
                "立即：针对勒索软件泄露检测启动事件响应。"
                "评估数据暴露范围并通知受影响方。"
            )
        if high:
            report["recommendations"].append(
                "紧急：强制检测到的泄露中所有账户重置密码。"
                "在所有服务上启用 MFA。"
            )
        report["recommendations"].append(
            "持续：继续暗网监控，以每周报告节奏推进。"
        )

        return report

    def full_scan(self) -> dict:
        """运行所有暗网监控检查。"""
        print(f"[*] 正在启动针对以下组织的暗网监控：{self.organization}")
        print(f"[*] 域名：{', '.join(self.domains)}")

        print("\n[*] 正在检查凭据泄露...")
        self.check_credential_leaks()

        print("\n[*] 正在检查勒索软件泄露站点...")
        self.check_ransomware_leaks()

        print(f"\n[+] 发现总数：{len(self.findings)}")
        return self.generate_report()


def main():
    parser = argparse.ArgumentParser(description="暗网监控工具")
    parser.add_argument("--org", required=True, help="组织名称")
    parser.add_argument("--domains", help="要监控的域名（逗号分隔）")
    parser.add_argument("--hibp-key", default="", help="HIBP API 密钥")
    parser.add_argument("--check-credentials", action="store_true")
    parser.add_argument("--check-ransomware", action="store_true")
    parser.add_argument("--full-scan", action="store_true")
    parser.add_argument("--output", default="darkweb_report.json", help="输出文件")

    args = parser.parse_args()
    domains = args.domains.split(",") if args.domains else []
    monitor = DarkWebMonitor(args.org, domains, args.hibp_key)

    if args.full_scan:
        report = monitor.full_scan()
    elif args.check_credentials:
        monitor.check_credential_leaks()
        report = monitor.generate_report()
    elif args.check_ransomware:
        monitor.check_ransomware_leaks()
        report = monitor.generate_report()
    else:
        report = monitor.full_scan()

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[+] 报告已保存至 {args.output}")
    print(json.dumps(report["executive_summary"], indent=2))


if __name__ == "__main__":
    main()

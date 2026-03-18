#!/usr/bin/env python3
"""
基于 Subfinder 的子域名枚举流水线（Subdomain Enumeration Pipeline with Subfinder）
自动化子域名发现、验证和报告生成。
"""

import subprocess
import json
import csv
import sys
import os
from datetime import datetime
from pathlib import Path


def run_subfinder(domain: str, output_dir: str, use_all_sources: bool = False) -> list:
    """对目标域名运行 Subfinder，返回发现的子域名列表。"""
    os.makedirs(output_dir, exist_ok=True)
    output_file = os.path.join(output_dir, f"{domain}_subdomains.txt")

    cmd = ["subfinder", "-d", domain, "-silent"]
    if use_all_sources:
        cmd.append("-all")

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    subdomains = [line.strip() for line in result.stdout.strip().split("\n") if line.strip()]

    with open(output_file, "w") as f:
        f.write("\n".join(subdomains))

    print(f"[+] 在 {domain} 发现 {len(subdomains)} 个子域名")
    return subdomains


def validate_with_httpx(subdomains: list, output_dir: str) -> list:
    """使用 httpx 验证已发现的子域名。"""
    input_data = "\n".join(subdomains)
    cmd = [
        "httpx", "-silent", "-status-code", "-title",
        "-tech-detect", "-json", "-no-color"
    ]

    result = subprocess.run(
        cmd, input=input_data, capture_output=True, text=True, timeout=600
    )

    live_hosts = []
    for line in result.stdout.strip().split("\n"):
        if line.strip():
            try:
                host_data = json.loads(line)
                live_hosts.append(host_data)
            except json.JSONDecodeError:
                continue

    output_file = os.path.join(output_dir, "live_hosts.json")
    with open(output_file, "w") as f:
        json.dump(live_hosts, f, indent=2)

    print(f"[+] 验证了 {len(live_hosts)} 个存活主机")
    return live_hosts


def detect_takeover_candidates(subdomains: list) -> list:
    """识别 CNAME 记录指向可被申请服务的子域名（子域名接管候选）。"""
    takeover_services = [
        "amazonaws.com", "azurewebsites.net", "cloudfront.net",
        "herokuapp.com", "github.io", "gitlab.io", "pantheon.io",
        "shopify.com", "surge.sh", "fastly.net", "ghost.io",
        "myshopify.com", "zendesk.com", "readme.io", "bitbucket.io"
    ]

    candidates = []
    for subdomain in subdomains:
        try:
            result = subprocess.run(
                ["dig", "+short", "CNAME", subdomain],
                capture_output=True, text=True, timeout=10
            )
            cname = result.stdout.strip()
            if cname:
                for service in takeover_services:
                    if service in cname:
                        candidates.append({
                            "subdomain": subdomain,
                            "cname": cname,
                            "service": service
                        })
                        break
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue

    return candidates


def generate_report(domain: str, subdomains: list, live_hosts: list,
                    takeover_candidates: list, output_dir: str) -> str:
    """生成枚举结果的 Markdown 报告。"""
    report_path = os.path.join(output_dir, f"{domain}_report.md")
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(report_path, "w") as f:
        f.write(f"# 子域名枚举报告: {domain}\n\n")
        f.write(f"**日期**: {timestamp}\n\n")
        f.write(f"## 摘要\n")
        f.write(f"- **发现子域名总数**: {len(subdomains)}\n")
        f.write(f"- **存活主机**: {len(live_hosts)}\n")
        f.write(f"- **子域名接管候选**: {len(takeover_candidates)}\n\n")

        f.write("## 存活主机\n\n")
        f.write("| URL | 状态 | 标题 | 技术栈 |\n")
        f.write("|-----|--------|-------|--------------|\n")
        for host in live_hosts:
            url = host.get("url", "N/A")
            status = host.get("status_code", "N/A")
            title = host.get("title", "N/A")
            techs = ", ".join(host.get("tech", [])) if host.get("tech") else "N/A"
            f.write(f"| {url} | {status} | {title} | {techs} |\n")

        if takeover_candidates:
            f.write("\n## 潜在子域名接管候选\n\n")
            f.write("| 子域名 | CNAME | 服务 |\n")
            f.write("|-----------|-------|---------|\n")
            for candidate in takeover_candidates:
                f.write(f"| {candidate['subdomain']} | {candidate['cname']} | {candidate['service']} |\n")

        f.write("\n## 所有发现的子域名\n\n")
        for sub in sorted(subdomains):
            f.write(f"- {sub}\n")

    print(f"[+] 报告已保存至 {report_path}")
    return report_path


def main():
    if len(sys.argv) < 2:
        print("用法: python process.py <domain> [output_dir] [--all]")
        sys.exit(1)

    domain = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith("--") else "./recon_output"
    use_all = "--all" in sys.argv

    print(f"[*] 开始对 {domain} 进行子域名枚举")
    subdomains = run_subfinder(domain, output_dir, use_all)

    if not subdomains:
        print("[-] 未发现子域名，退出。")
        sys.exit(0)

    print("[*] 使用 httpx 验证存活主机...")
    live_hosts = validate_with_httpx(subdomains, output_dir)

    print("[*] 检查子域名接管候选...")
    takeover_candidates = detect_takeover_candidates(subdomains)

    print("[*] 生成报告...")
    generate_report(domain, subdomains, live_hosts, takeover_candidates, output_dir)

    print(f"[+] 枚举完成。结果已保存至 {output_dir}/")


if __name__ == "__main__":
    main()

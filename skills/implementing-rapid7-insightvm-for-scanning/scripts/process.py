#!/usr/bin/env python3
"""
Rapid7 InsightVM 扫描自动化与报告工具

通过 InsightVM API v3 自动化扫描操作、资产查询和漏洞报告。

依赖：
    pip install requests pandas tabulate

用法：
    python process.py sites                          # 列出所有站点
    python process.py scan --site-id 1               # 启动站点扫描
    python process.py status --scan-id 12345         # 检查扫描状态
    python process.py vulns --asset-id 42            # 获取资产漏洞
    python process.py report --site-id 1 --output report.csv  # 导出报告
"""

import argparse
import json
import sys
import time
import urllib3
from datetime import datetime

import pandas as pd
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class InsightVMAPI:
    """Rapid7 InsightVM API v3 客户端。"""

    def __init__(self, console_url, username=None, password=None, api_key=None):
        self.base_url = f"{console_url.rstrip('/')}/api/3"
        self.session = requests.Session()
        self.session.verify = False

        if api_key:
            self.session.headers.update({
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            })
        elif username and password:
            self.session.auth = (username, password)
            self.session.headers.update({"Content-Type": "application/json"})
        else:
            raise ValueError("请提供 api_key 或 username/password")

    def _get_paginated(self, endpoint, params=None):
        """获取分页端点的所有数据。"""
        all_resources = []
        page = 0
        while True:
            p = params.copy() if params else {}
            p["page"] = page
            p["size"] = 100
            response = self.session.get(
                f"{self.base_url}/{endpoint}", params=p, timeout=60
            )
            response.raise_for_status()
            data = response.json()
            resources = data.get("resources", [])
            all_resources.extend(resources)
            total_pages = data.get("page", {}).get("totalPages", 1)
            page += 1
            if page >= total_pages:
                break
        return all_resources

    def list_sites(self):
        """列出所有扫描站点。"""
        return self._get_paginated("sites")

    def get_site(self, site_id):
        """获取特定站点的详情。"""
        response = self.session.get(
            f"{self.base_url}/sites/{site_id}", timeout=30
        )
        response.raise_for_status()
        return response.json()

    def start_scan(self, site_id, engine_id=None, template_id=None, hosts=None):
        """启动站点扫描。"""
        payload = {}
        if engine_id:
            payload["engineId"] = engine_id
        if template_id:
            payload["templateId"] = template_id
        if hosts:
            payload["hosts"] = hosts

        response = self.session.post(
            f"{self.base_url}/sites/{site_id}/scans",
            json=payload, timeout=30
        )
        response.raise_for_status()
        return response.json()

    def get_scan_status(self, scan_id):
        """获取扫描状态。"""
        response = self.session.get(
            f"{self.base_url}/scans/{scan_id}", timeout=30
        )
        response.raise_for_status()
        return response.json()

    def wait_for_scan(self, scan_id, poll_interval=30, timeout=3600):
        """等待扫描完成。"""
        start_time = time.time()
        while time.time() - start_time < timeout:
            status = self.get_scan_status(scan_id)
            state = status.get("status", "unknown")
            print(f"  扫描 {scan_id}：{state} "
                  f"（{status.get('assets', 0)} 项资产，"
                  f"{status.get('vulnerabilities', {}).get('total', 0)} 项漏洞）")
            if state in ("finished", "stopped", "error", "aborted"):
                return status
            time.sleep(poll_interval)
        print(f"  [!] 扫描超时（{timeout}s）")
        return None

    def get_site_assets(self, site_id):
        """获取站点的所有资产。"""
        return self._get_paginated(f"sites/{site_id}/assets")

    def get_asset_vulnerabilities(self, asset_id):
        """获取特定资产的漏洞。"""
        return self._get_paginated(f"assets/{asset_id}/vulnerabilities")

    def get_vulnerability_details(self, vuln_id):
        """获取特定漏洞的详情。"""
        response = self.session.get(
            f"{self.base_url}/vulnerabilities/{vuln_id}", timeout=30
        )
        response.raise_for_status()
        return response.json()

    def list_scan_engines(self):
        """列出所有扫描引擎。"""
        return self._get_paginated("scan_engines")

    def list_scan_templates(self):
        """列出可用的扫描模板。"""
        return self._get_paginated("scan_templates")


def cmd_list_sites(api):
    """列出所有已配置的站点。"""
    sites = api.list_sites()
    if not sites:
        print("未配置任何站点。")
        return

    print(f"\n{'ID':<6} {'名称':<35} {'资产数':<10} {'上次扫描':<20}")
    print("-" * 75)
    for site in sites:
        last_scan = site.get("lastScanTime", "从未")
        if last_scan != "从未":
            last_scan = last_scan[:19]
        print(f"{site['id']:<6} {site['name'][:34]:<35} "
              f"{site.get('assets', 0):<10} {last_scan:<20}")


def cmd_start_scan(api, site_id, engine_id=None, template_id=None, wait=False):
    """启动站点扫描。"""
    print(f"[*] 正在启动站点 {site_id} 的扫描...")
    result = api.start_scan(site_id, engine_id, template_id)
    scan_id = result.get("id")
    print(f"[+] 扫描已启动：ID={scan_id}")

    if wait and scan_id:
        print("[*] 等待扫描完成...")
        final_status = api.wait_for_scan(scan_id)
        if final_status:
            print(f"\n[+] 扫描已完成：{final_status.get('status')}")
            vulns = final_status.get("vulnerabilities", {})
            print(f"    漏洞总数：{vulns.get('total', 0)}")
            print(f"    严重：{vulns.get('critical', 0)}")
            print(f"    高危：{vulns.get('severe', 0)}")
            print(f"    中危：{vulns.get('moderate', 0)}")


def cmd_scan_status(api, scan_id):
    """检查扫描状态。"""
    status = api.get_scan_status(scan_id)
    print(f"\n扫描 ID：    {status.get('id')}")
    print(f"状态：       {status.get('status')}")
    print(f"开始时间：   {status.get('startTime', 'N/A')}")
    print(f"结束时间：   {status.get('endTime', 'N/A')}")
    print(f"资产数：     {status.get('assets', 0)}")
    vulns = status.get("vulnerabilities", {})
    print(f"漏洞总数：   {vulns.get('total', 0)}")
    print(f"  严重：     {vulns.get('critical', 0)}")
    print(f"  高危：     {vulns.get('severe', 0)}")
    print(f"  中危：     {vulns.get('moderate', 0)}")


def cmd_asset_vulns(api, asset_id):
    """列出资产的漏洞。"""
    vulns = api.get_asset_vulnerabilities(asset_id)
    if not vulns:
        print(f"未发现资产 {asset_id} 的漏洞。")
        return

    print(f"\n资产 {asset_id} 的漏洞：共 {len(vulns)} 项\n")
    print(f"{'漏洞 ID':<40} {'严重性':<10} {'CVSS':<8} {'状态':<12}")
    print("-" * 72)
    for v in sorted(vulns, key=lambda x: x.get("severity", ""), reverse=True):
        print(f"{v.get('id', 'N/A')[:39]:<40} "
              f"{v.get('severity', 'N/A'):<10} "
              f"{v.get('cvssV3Score', 'N/A'):<8} "
              f"{v.get('status', 'N/A'):<12}")


def cmd_export_report(api, site_id, output_file):
    """将站点的漏洞报告导出为 CSV。"""
    print(f"[*] 正在获取站点 {site_id} 的资产...")
    assets = api.get_site_assets(site_id)
    print(f"[+] 发现 {len(assets)} 项资产")

    all_findings = []
    for asset in assets:
        asset_id = asset.get("id")
        hostname = asset.get("hostName", asset.get("ip", "unknown"))
        ip = asset.get("ip", "N/A")
        os_name = asset.get("os", {}).get("description", "未知")

        vulns = api.get_asset_vulnerabilities(asset_id)
        for v in vulns:
            all_findings.append({
                "asset_id": asset_id,
                "hostname": hostname,
                "ip_address": ip,
                "os": os_name,
                "vulnerability_id": v.get("id", ""),
                "severity": v.get("severity", ""),
                "cvss_v3_score": v.get("cvssV3Score", ""),
                "status": v.get("status", ""),
                "first_found": v.get("since", ""),
            })

        print(f"  已处理 {hostname}：{len(vulns)} 项漏洞")

    if all_findings:
        df = pd.DataFrame(all_findings)
        df = df.sort_values(["cvss_v3_score", "severity"], ascending=[False, False])
        df.to_csv(output_file, index=False)
        print(f"\n[+] 报告已导出至 {output_file}")
        print(f"    发现总数：{len(all_findings)}")
        print(f"\n    严重性分布：")
        print(df["severity"].value_counts().to_string())
    else:
        print("[!] 无发现结果可导出。")


def main():
    parser = argparse.ArgumentParser(
        description="Rapid7 InsightVM 扫描自动化工具"
    )
    parser.add_argument("--console", default="https://localhost:3780",
                        help="InsightVM 控制台 URL")
    parser.add_argument("--username", help="控制台用户名")
    parser.add_argument("--password", help="控制台密码")
    parser.add_argument("--api-key", help="API 密钥（用户名/密码的替代方案）")

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("sites", help="列出所有扫描站点")

    scan_p = subparsers.add_parser("scan", help="启动扫描")
    scan_p.add_argument("--site-id", type=int, required=True)
    scan_p.add_argument("--engine-id", type=int)
    scan_p.add_argument("--template-id", type=str)
    scan_p.add_argument("--wait", action="store_true")

    status_p = subparsers.add_parser("status", help="检查扫描状态")
    status_p.add_argument("--scan-id", type=int, required=True)

    vuln_p = subparsers.add_parser("vulns", help="列出资产漏洞")
    vuln_p.add_argument("--asset-id", type=int, required=True)

    report_p = subparsers.add_parser("report", help="导出漏洞报告")
    report_p.add_argument("--site-id", type=int, required=True)
    report_p.add_argument("--output", default="insightvm_report.csv")

    subparsers.add_parser("engines", help="列出扫描引擎")
    subparsers.add_parser("templates", help="列出扫描模板")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    api = InsightVMAPI(
        args.console,
        username=args.username,
        password=args.password,
        api_key=args.api_key
    )

    if args.command == "sites":
        cmd_list_sites(api)
    elif args.command == "scan":
        cmd_start_scan(api, args.site_id, args.engine_id,
                       args.template_id, args.wait)
    elif args.command == "status":
        cmd_scan_status(api, args.scan_id)
    elif args.command == "vulns":
        cmd_asset_vulns(api, args.asset_id)
    elif args.command == "report":
        cmd_export_report(api, args.site_id, args.output)
    elif args.command == "engines":
        engines = api.list_scan_engines()
        for e in engines:
            print(f"  引擎 {e['id']}：{e['name']} - {e.get('address', 'N/A')}")
    elif args.command == "templates":
        templates = api.list_scan_templates()
        for t in templates:
            print(f"  {t['id']}：{t['name']}")


if __name__ == "__main__":
    main()

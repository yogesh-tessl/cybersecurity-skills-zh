#!/usr/bin/env python3
"""
Nessus 基础设施扫描自动化脚本（Nessus Infrastructure Scanning Automation Script）

通过 Nessus REST API 自动化漏洞扫描工作流：
- 创建并启动扫描
- 监控扫描进度
- 导出并解析结果
- 生成按严重性分类的摘要报告

Requirements:
    pip install requests defusedxml pandas jinja2

Usage:
    python process.py --host https://localhost:8834 --user admin --password <pass> --targets 192.168.1.0/24
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import requests
import defusedxml.ElementTree as ET
import pandas as pd

# 抑制 Nessus 自签名证书的 SSL 警告
requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)


class NessusScanner:
    """通过 REST API 管理 Nessus 漏洞扫描。"""

    def __init__(self, host: str, username: str, password: str, verify_ssl: bool = False):
        self.host = host.rstrip("/")
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.token = None
        self.headers = {"Content-Type": "application/json"}

    def authenticate(self) -> bool:
        """向 Nessus 进行身份验证并获取会话令牌。"""
        url = f"{self.host}/session"
        payload = {"username": self.username, "password": self.password}
        response = requests.post(url, json=payload, verify=self.verify_ssl)
        if response.status_code == 200:
            self.token = response.json()["token"]
            self.headers["X-Cookie"] = f"token={self.token}"
            print(f"[+] 已成功认证至 {self.host}")
            return True
        else:
            print(f"[-] 认证失败: {response.status_code} {response.text}")
            return False

    def logout(self):
        """销毁当前会话。"""
        if self.token:
            url = f"{self.host}/session"
            requests.delete(url, headers=self.headers, verify=self.verify_ssl)
            print("[+] 会话已销毁")

    def list_scan_templates(self) -> list:
        """获取可用的扫描模板。"""
        url = f"{self.host}/editor/scan/templates"
        response = requests.get(url, headers=self.headers, verify=self.verify_ssl)
        if response.status_code == 200:
            templates = response.json().get("templates", [])
            return [{"uuid": t["uuid"], "name": t["name"], "title": t["title"]} for t in templates]
        return []

    def get_template_uuid(self, template_name: str = "advanced") -> str:
        """获取指定扫描模板的 UUID。"""
        templates = self.list_scan_templates()
        for t in templates:
            if t["name"] == template_name:
                return t["uuid"]
        if templates:
            return templates[0]["uuid"]
        raise ValueError(f"未找到匹配模板: '{template_name}'")

    def create_scan(self, name: str, targets: str, template_name: str = "advanced",
                    credentials: dict = None, policy_id: int = None) -> int:
        """创建新的扫描配置。"""
        url = f"{self.host}/scans"
        template_uuid = self.get_template_uuid(template_name)

        settings = {
            "name": name,
            "text_targets": targets,
            "launch": "ON_DEMAND",
            "enabled": True,
            "description": f"自动化基础设施扫描，创建于 {datetime.now().isoformat()}"
        }

        if policy_id:
            settings["policy_id"] = policy_id

        payload = {"uuid": template_uuid, "settings": settings}

        if credentials:
            payload["credentials"] = credentials

        response = requests.post(url, headers=self.headers, json=payload, verify=self.verify_ssl)
        if response.status_code == 200:
            scan_id = response.json()["scan"]["id"]
            print(f"[+] 扫描已创建: ID={scan_id}, 名称='{name}'")
            return scan_id
        else:
            raise RuntimeError(f"创建扫描失败: {response.status_code} {response.text}")

    def launch_scan(self, scan_id: int) -> str:
        """启动扫描并返回扫描 UUID。"""
        url = f"{self.host}/scans/{scan_id}/launch"
        response = requests.post(url, headers=self.headers, verify=self.verify_ssl)
        if response.status_code == 200:
            scan_uuid = response.json().get("scan_uuid", "")
            print(f"[+] 扫描 {scan_id} 已启动（UUID: {scan_uuid}）")
            return scan_uuid
        else:
            raise RuntimeError(f"启动扫描失败: {response.status_code}")

    def get_scan_status(self, scan_id: int) -> dict:
        """获取当前扫描状态和摘要。"""
        url = f"{self.host}/scans/{scan_id}"
        response = requests.get(url, headers=self.headers, verify=self.verify_ssl)
        if response.status_code == 200:
            data = response.json()
            info = data.get("info", {})
            return {
                "status": info.get("status", "unknown"),
                "host_count": info.get("hostcount", 0),
                "scanner_name": info.get("scanner_name", ""),
                "policy": info.get("policy", ""),
                "hosts": data.get("hosts", []),
                "vulnerabilities": data.get("vulnerabilities", [])
            }
        return {"status": "error"}

    def wait_for_scan(self, scan_id: int, poll_interval: int = 30, timeout: int = 7200) -> bool:
        """轮询扫描状态直至完成或超时。"""
        start_time = time.time()
        print(f"[*] 等待扫描 {scan_id} 完成（超时: {timeout}s）...")

        while time.time() - start_time < timeout:
            status = self.get_scan_status(scan_id)
            current = status["status"]
            elapsed = int(time.time() - start_time)

            if current == "completed":
                print(f"[+] 扫描在 {elapsed}s 内完成。已扫描主机: {status['host_count']}")
                return True
            elif current in ("canceled", "aborted"):
                print(f"[-] 扫描在 {elapsed}s 后被 {current}")
                return False
            elif current == "running":
                print(f"[*] 扫描运行中...（已过 {elapsed}s，{status['host_count']} 台主机）")
            else:
                print(f"[*] 扫描状态: {current}（已过 {elapsed}s）")

            time.sleep(poll_interval)

        print(f"[-] 扫描在 {timeout}s 后超时")
        return False

    def export_scan(self, scan_id: int, export_format: str = "nessus",
                    output_dir: str = ".") -> str:
        """将扫描结果导出至文件。"""
        url = f"{self.host}/scans/{scan_id}/export"
        payload = {"format": export_format}

        if export_format == "csv":
            payload["reportContents"] = {
                "csvColumns": {
                    "id": True, "cve": True, "cvss": True, "risk": True,
                    "hostname": True, "protocol": True, "port": True,
                    "plugin_name": True, "synopsis": True, "description": True,
                    "solution": True, "see_also": True, "plugin_output": True
                }
            }

        response = requests.post(url, headers=self.headers, json=payload, verify=self.verify_ssl)
        if response.status_code != 200:
            raise RuntimeError(f"导出请求失败: {response.status_code}")

        file_id = response.json()["file"]
        print(f"[*] 已请求导出（file_id: {file_id}，格式: {export_format}）")

        # 轮询导出状态
        status_url = f"{self.host}/scans/{scan_id}/export/{file_id}/status"
        for _ in range(60):
            status_resp = requests.get(status_url, headers=self.headers, verify=self.verify_ssl)
            if status_resp.status_code == 200 and status_resp.json().get("status") == "ready":
                break
            time.sleep(5)

        # 下载文件
        download_url = f"{self.host}/scans/{scan_id}/export/{file_id}/download"
        download_resp = requests.get(download_url, headers=self.headers, verify=self.verify_ssl)

        ext = {"nessus": "nessus", "csv": "csv", "html": "html", "pdf": "pdf"}.get(export_format, "xml")
        output_path = os.path.join(output_dir, f"scan_{scan_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext}")

        with open(output_path, "wb") as f:
            f.write(download_resp.content)

        print(f"[+] 结果已导出至: {output_path}")
        return output_path


class NessusResultParser:
    """解析和分析 Nessus 扫描结果（.nessus XML 格式）。"""

    SEVERITY_MAP = {0: "Informational（信息）", 1: "Low（低）", 2: "Medium（中）", 3: "High（高）", 4: "Critical（严重）"}

    def __init__(self, nessus_file: str):
        self.nessus_file = nessus_file
        self.tree = ET.parse(nessus_file)
        self.root = self.tree.getroot()
        self.findings = []

    def parse(self) -> list:
        """从 .nessus XML 文件解析所有发现。"""
        self.findings = []

        for report in self.root.findall(".//Report"):
            for host in report.findall("ReportHost"):
                hostname = host.get("name", "unknown")
                host_ip = ""
                host_os = ""

                # 提取主机属性
                for tag in host.findall(".//HostProperties/tag"):
                    if tag.get("name") == "host-ip":
                        host_ip = tag.text or ""
                    elif tag.get("name") == "operating-system":
                        host_os = tag.text or ""

                for item in host.findall("ReportItem"):
                    severity = int(item.get("severity", "0"))
                    plugin_id = item.get("pluginID", "")
                    plugin_name = item.get("pluginName", "")
                    port = item.get("port", "0")
                    protocol = item.get("protocol", "")
                    svc_name = item.get("svc_name", "")

                    finding = {
                        "hostname": hostname,
                        "host_ip": host_ip,
                        "host_os": host_os,
                        "plugin_id": plugin_id,
                        "plugin_name": plugin_name,
                        "severity": severity,
                        "severity_name": self.SEVERITY_MAP.get(severity, "Unknown"),
                        "port": port,
                        "protocol": protocol,
                        "service": svc_name,
                        "cvss_base": item.findtext("cvss3_base_score", item.findtext("cvss_base_score", "0")),
                        "cve": item.findtext("cve", ""),
                        "synopsis": item.findtext("synopsis", ""),
                        "description": item.findtext("description", ""),
                        "solution": item.findtext("solution", ""),
                        "see_also": item.findtext("see_also", ""),
                        "plugin_output": item.findtext("plugin_output", ""),
                        "exploit_available": item.findtext("exploit_available", "false"),
                        "exploitability_ease": item.findtext("exploitability_ease", ""),
                    }
                    self.findings.append(finding)

        print(f"[+] 已从 {self.nessus_file} 解析 {len(self.findings)} 个发现")
        return self.findings

    def to_dataframe(self) -> pd.DataFrame:
        """将发现转换为 pandas DataFrame。"""
        if not self.findings:
            self.parse()
        return pd.DataFrame(self.findings)

    def severity_summary(self) -> dict:
        """生成严重性分类摘要。"""
        df = self.to_dataframe()
        summary = df["severity_name"].value_counts().to_dict()
        return {
            "Critical（严重）": summary.get("Critical（严重）", 0),
            "High（高）": summary.get("High（高）", 0),
            "Medium（中）": summary.get("Medium（中）", 0),
            "Low（低）": summary.get("Low（低）", 0),
            "Informational（信息）": summary.get("Informational（信息）", 0),
            "Total（总计）": len(df),
            "Unique Hosts（唯一主机）": df["hostname"].nunique(),
            "Unique Plugins（唯一插件）": df["plugin_id"].nunique(),
            "Exploitable（可利用）": len(df[df["exploit_available"] == "true"])
        }

    def top_vulnerabilities(self, n: int = 20) -> pd.DataFrame:
        """按严重性和受影响主机数获取前 N 个漏洞。"""
        df = self.to_dataframe()
        vuln_df = df[df["severity"] >= 2].copy()

        top = (vuln_df.groupby(["plugin_id", "plugin_name", "severity_name", "cvss_base", "cve"])
               .agg(affected_hosts=("hostname", "nunique"))
               .reset_index()
               .sort_values(["severity_name", "affected_hosts"], ascending=[True, False])
               .head(n))

        return top

    def host_risk_scores(self) -> pd.DataFrame:
        """基于漏洞严重性计算每台主机的风险分数。"""
        df = self.to_dataframe()
        severity_weights = {4: 10, 3: 5, 2: 2, 1: 0.5, 0: 0}

        df["weight"] = df["severity"].map(severity_weights)
        host_scores = (df.groupby(["hostname", "host_ip", "host_os"])
                       .agg(
                           risk_score=("weight", "sum"),
                           critical=("severity", lambda x: (x == 4).sum()),
                           high=("severity", lambda x: (x == 3).sum()),
                           medium=("severity", lambda x: (x == 2).sum()),
                           low=("severity", lambda x: (x == 1).sum()),
                           total_findings=("severity", "count")
                       )
                       .reset_index()
                       .sort_values("risk_score", ascending=False))

        return host_scores

    def generate_report(self, output_path: str):
        """生成 HTML 摘要报告。"""
        summary = self.severity_summary()
        top_vulns = self.top_vulnerabilities()
        host_risks = self.host_risk_scores().head(20)

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Nessus 扫描报告 - {datetime.now().strftime('%Y-%m-%d')}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .header {{ background: #1a1a2e; color: white; padding: 20px; border-radius: 8px; }}
        .summary {{ display: flex; gap: 15px; margin: 20px 0; }}
        .card {{ background: white; padding: 20px; border-radius: 8px; flex: 1;
                 box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }}
        .critical {{ border-top: 4px solid #e74c3c; }}
        .high {{ border-top: 4px solid #e67e22; }}
        .medium {{ border-top: 4px solid #f1c40f; }}
        .low {{ border-top: 4px solid #3498db; }}
        .card h3 {{ margin: 0; font-size: 2em; }}
        .card p {{ margin: 5px 0 0; color: #666; }}
        table {{ width: 100%; border-collapse: collapse; background: white;
                 border-radius: 8px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th {{ background: #2c3e50; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
        tr:hover {{ background: #f8f9fa; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>漏洞扫描报告（Vulnerability Scan Report）</h1>
        <p>生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 来源: {self.nessus_file}</p>
    </div>

    <div class="summary">
        <div class="card critical"><h3>{summary.get('Critical（严重）', 0)}</h3><p>严重</p></div>
        <div class="card high"><h3>{summary.get('High（高）', 0)}</h3><p>高危</p></div>
        <div class="card medium"><h3>{summary.get('Medium（中）', 0)}</h3><p>中危</p></div>
        <div class="card low"><h3>{summary.get('Low（低）', 0)}</h3><p>低危</p></div>
    </div>

    <p><strong>总发现数:</strong> {summary.get('Total（总计）', 0)} |
       <strong>唯一主机:</strong> {summary.get('Unique Hosts（唯一主机）', 0)} |
       <strong>可利用:</strong> {summary.get('Exploitable（可利用）', 0)}</p>

    <h2>Top 漏洞</h2>
    <table>
        <tr><th>插件 ID</th><th>名称</th><th>严重性</th><th>CVSS</th><th>CVE</th><th>受影响主机</th></tr>
        {''.join(f'<tr><td>{r.plugin_id}</td><td>{r.plugin_name}</td><td>{r.severity_name}</td><td>{r.cvss_base}</td><td>{r.cve}</td><td>{r.affected_hosts}</td></tr>' for r in top_vulns.itertuples())}
    </table>

    <h2>主机风险分数（Top 20）</h2>
    <table>
        <tr><th>主机</th><th>IP</th><th>操作系统</th><th>风险分数</th><th>严重</th><th>高危</th><th>中危</th><th>总计</th></tr>
        {''.join(f'<tr><td>{r.hostname}</td><td>{r.host_ip}</td><td>{str(r.host_os)[:50]}</td><td>{r.risk_score:.0f}</td><td>{r.critical}</td><td>{r.high}</td><td>{r.medium}</td><td>{r.total_findings}</td></tr>' for r in host_risks.itertuples())}
    </table>
</body>
</html>"""

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] 报告已生成: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Nessus 基础设施扫描自动化")
    subparsers = parser.add_subparsers(dest="command", help="可用命令")

    # 扫描命令
    scan_parser = subparsers.add_parser("scan", help="创建并运行漏洞扫描")
    scan_parser.add_argument("--host", required=True, help="Nessus 服务器 URL（如 https://localhost:8834）")
    scan_parser.add_argument("--user", required=True, help="Nessus 用户名")
    scan_parser.add_argument("--password", required=True, help="Nessus 密码")
    scan_parser.add_argument("--targets", required=True, help="目标 IP/范围（逗号分隔或 CIDR）")
    scan_parser.add_argument("--name", default=None, help="扫描名称")
    scan_parser.add_argument("--template", default="advanced", help="扫描模板名称")
    scan_parser.add_argument("--export-format", default="nessus", choices=["nessus", "csv", "html", "pdf"])
    scan_parser.add_argument("--output-dir", default=".", help="导出结果的目录")
    scan_parser.add_argument("--timeout", type=int, default=7200, help="扫描超时时间（秒）")

    # 解析命令
    parse_parser = subparsers.add_parser("parse", help="解析并分析 .nessus 扫描结果")
    parse_parser.add_argument("--file", required=True, help=".nessus XML 文件路径")
    parse_parser.add_argument("--report", default=None, help="HTML 报告输出路径")
    parse_parser.add_argument("--csv-output", default=None, help="将发现导出至 CSV")
    parse_parser.add_argument("--min-severity", type=int, default=0, choices=[0, 1, 2, 3, 4],
                              help="最低包含严重性（0=信息，4=严重）")

    args = parser.parse_args()

    if args.command == "scan":
        scanner = NessusScanner(args.host, args.user, args.password)

        if not scanner.authenticate():
            sys.exit(1)

        try:
            scan_name = args.name or f"Infrastructure_Scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            scan_id = scanner.create_scan(scan_name, args.targets, args.template)
            scanner.launch_scan(scan_id)

            if scanner.wait_for_scan(scan_id, timeout=args.timeout):
                os.makedirs(args.output_dir, exist_ok=True)
                export_path = scanner.export_scan(scan_id, args.export_format, args.output_dir)

                # 如果以 nessus 格式导出则自动解析
                if args.export_format == "nessus":
                    result_parser = NessusResultParser(export_path)
                    result_parser.parse()
                    summary = result_parser.severity_summary()
                    print("\n=== 扫描摘要 ===")
                    for key, value in summary.items():
                        print(f"  {key}: {value}")

                    report_path = os.path.join(args.output_dir, f"report_{scan_id}.html")
                    result_parser.generate_report(report_path)
            else:
                print("[-] 扫描未成功完成")
                sys.exit(1)
        finally:
            scanner.logout()

    elif args.command == "parse":
        result_parser = NessusResultParser(args.file)
        result_parser.parse()

        summary = result_parser.severity_summary()
        print("\n=== 漏洞摘要 ===")
        for key, value in summary.items():
            print(f"  {key}: {value}")

        if args.min_severity > 0:
            df = result_parser.to_dataframe()
            filtered = df[df["severity"] >= args.min_severity]
            print(f"\n[*] 严重性 >= {args.min_severity} 的发现: {len(filtered)}")

        if args.report:
            result_parser.generate_report(args.report)

        if args.csv_output:
            df = result_parser.to_dataframe()
            df.to_csv(args.csv_output, index=False)
            print(f"[+] CSV 已导出至: {args.csv_output}")

        print("\n=== Top 10 漏洞 ===")
        top = result_parser.top_vulnerabilities(10)
        print(top.to_string(index=False))

        print("\n=== Top 10 高风险主机 ===")
        hosts = result_parser.host_risk_scores().head(10)
        print(hosts.to_string(index=False))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()

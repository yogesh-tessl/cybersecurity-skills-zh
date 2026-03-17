#!/usr/bin/env python3
"""
社会工程学渗透测试 — 活动指标处理器

处理 GoPhish 活动结果并生成分析报告。
依赖：用于 GoPhish API 交互的 requests 库。

用法：
    python process.py --gophish-url https://localhost:3333 --api-key <key> --output ./results
"""

import json
import csv
import argparse
import datetime
from pathlib import Path
from typing import Optional

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("安装 requests：pip install requests")
    raise


class GoPhishClient:
    """GoPhish REST API 客户端。"""

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {api_key}"}
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self.session.verify = False

    def get_campaigns(self) -> list[dict]:
        resp = self.session.get(f"{self.base_url}/api/campaigns/")
        resp.raise_for_status()
        return resp.json()

    def get_campaign(self, campaign_id: int) -> dict:
        resp = self.session.get(f"{self.base_url}/api/campaigns/{campaign_id}")
        resp.raise_for_status()
        return resp.json()

    def get_campaign_results(self, campaign_id: int) -> dict:
        resp = self.session.get(f"{self.base_url}/api/campaigns/{campaign_id}/results")
        resp.raise_for_status()
        return resp.json()


def analyze_campaign(campaign: dict) -> dict:
    """分析单个活动的结果数据。"""
    results = campaign.get("results", [])
    timeline = campaign.get("timeline", [])

    stats = {
        "campaign_name": campaign.get("name", "未知"),
        "total_targets": len(results),
        "emails_sent": 0,
        "emails_opened": 0,
        "links_clicked": 0,
        "credentials_submitted": 0,
        "emails_reported": 0,
        "errors": 0,
    }

    for entry in results:
        status = entry.get("status", "")
        if status == "Email Sent" or status in ("Email Opened", "Clicked Link",
                                                  "Submitted Data", "Email Reported"):
            stats["emails_sent"] += 1
        if status in ("Email Opened", "Clicked Link", "Submitted Data"):
            stats["emails_opened"] += 1
        if status in ("Clicked Link", "Submitted Data"):
            stats["links_clicked"] += 1
        if status == "Submitted Data":
            stats["credentials_submitted"] += 1
        if status == "Email Reported":
            stats["emails_reported"] += 1
        if status == "Error":
            stats["errors"] += 1

    # 计算各项比率
    total = stats["total_targets"]
    if total > 0:
        stats["open_rate"] = round(stats["emails_opened"] / total * 100, 1)
        stats["click_rate"] = round(stats["links_clicked"] / total * 100, 1)
        stats["submit_rate"] = round(stats["credentials_submitted"] / total * 100, 1)
        stats["report_rate"] = round(stats["emails_reported"] / total * 100, 1)
    else:
        stats["open_rate"] = stats["click_rate"] = stats["submit_rate"] = stats["report_rate"] = 0

    return stats


def analyze_by_department(results: list[dict]) -> dict[str, dict]:
    """按部门/职位对结果进行细分分析。"""
    departments = {}
    for entry in results:
        dept = entry.get("position", "未知")
        if dept not in departments:
            departments[dept] = {
                "total": 0, "clicked": 0, "submitted": 0, "reported": 0
            }
        departments[dept]["total"] += 1
        status = entry.get("status", "")
        if status in ("Clicked Link", "Submitted Data"):
            departments[dept]["clicked"] += 1
        if status == "Submitted Data":
            departments[dept]["submitted"] += 1
        if status == "Email Reported":
            departments[dept]["reported"] += 1

    return departments


def generate_report(stats: dict, dept_analysis: dict, output_dir: Path) -> str:
    """生成活动分析报告。"""
    report_file = output_dir / "se_campaign_report.md"
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    with open(report_file, "w") as f:
        f.write("# 社会工程学活动分析报告\n\n")
        f.write(f"**活动：** {stats['campaign_name']}\n")
        f.write(f"**生成时间：** {timestamp}\n\n---\n\n")

        f.write("## 活动指标\n\n")
        f.write("| 指标 | 数量 | 比率 |\n")
        f.write("|--------|-------|------|\n")
        f.write(f"| 目标总数 | {stats['total_targets']} | 100% |\n")
        f.write(f"| 邮件发送数 | {stats['emails_sent']} | — |\n")
        f.write(f"| 邮件打开数 | {stats['emails_opened']} | {stats['open_rate']}% |\n")
        f.write(f"| 链接点击数 | {stats['links_clicked']} | {stats['click_rate']}% |\n")
        f.write(f"| 凭证提交数 | {stats['credentials_submitted']} | {stats['submit_rate']}% |\n")
        f.write(f"| 上报安全团队数 | {stats['emails_reported']} | {stats['report_rate']}% |\n\n")

        f.write("## 部门细分\n\n")
        f.write("| 部门 | 总计 | 已点击 | 已提交 | 已举报 |\n")
        f.write("|-----------|-------|---------|-----------|----------|\n")
        for dept, data in sorted(dept_analysis.items()):
            f.write(f"| {dept} | {data['total']} | {data['clicked']} | {data['submitted']} | {data['reported']} |\n")
        f.write("\n")

        f.write("## 风险评估\n\n")
        if stats["submit_rate"] > 20:
            risk = "严重"
        elif stats["submit_rate"] > 10:
            risk = "高"
        elif stats["submit_rate"] > 5:
            risk = "中"
        else:
            risk = "低"
        f.write(f"**综合风险等级：{risk}**\n\n")

        f.write("## 修复建议\n\n")
        f.write("1. 部署抗钓鱼 MFA（FIDO2/WebAuthn）\n")
        f.write("2. 针对高风险部门实施专项培训\n")
        f.write("3. 部署含 URL 沙箱的邮件安全网关\n")
        f.write("4. 建立钓鱼邮件举报按钮及奖励机制\n")
        f.write("5. 每季度开展钓鱼模拟演练\n")

    print(f"[+] 报告已生成：{report_file}")
    return str(report_file)


def main():
    parser = argparse.ArgumentParser(description="社会工程学活动分析")
    parser.add_argument("--gophish-url", default="https://localhost:3333")
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--campaign-id", type=int, help="指定活动 ID")
    parser.add_argument("--output", default="./results")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    client = GoPhishClient(args.gophish_url, args.api_key)

    if args.campaign_id:
        campaign = client.get_campaign(args.campaign_id)
        stats = analyze_campaign(campaign)
        dept_analysis = analyze_by_department(campaign.get("results", []))
        generate_report(stats, dept_analysis, output_dir)
    else:
        campaigns = client.get_campaigns()
        for campaign in campaigns:
            stats = analyze_campaign(campaign)
            dept_analysis = analyze_by_department(campaign.get("results", []))
            generate_report(stats, dept_analysis, output_dir)
            print(f"[+] 已处理活动：{campaign.get('name')}")


if __name__ == "__main__":
    main()

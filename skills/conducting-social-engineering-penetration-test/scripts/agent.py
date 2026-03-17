#!/usr/bin/env python3
"""使用 GoPhish API 进行社会工程学渗透测试管理的代理。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("安装依赖：pip install requests")
    sys.exit(1)


class GoPhishClient:
    """用于钓鱼活动管理的 GoPhish API 客户端。"""

    def __init__(self, base_url, api_key):
        self.base_url = base_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    def _get(self, endpoint):
        resp = requests.get(f"{self.base_url}/api/{endpoint}", headers=self.headers, verify=False)
        resp.raise_for_status()
        return resp.json()

    def _post(self, endpoint, data):
        resp = requests.post(f"{self.base_url}/api/{endpoint}", headers=self.headers,
                             json=data, verify=False)
        resp.raise_for_status()
        return resp.json()

    def list_campaigns(self):
        return self._get("campaigns/")

    def get_campaign_results(self, campaign_id):
        return self._get(f"campaigns/{campaign_id}/results")

    def create_sending_profile(self, name, host, from_addr, username, password):
        return self._post("smtp/", {
            "name": name, "host": host, "from_address": from_addr,
            "username": username, "password": password, "ignore_cert_errors": True,
        })

    def create_template(self, name, subject, html, text=""):
        return self._post("templates/", {
            "name": name, "subject": subject, "html": html, "text": text,
        })

    def create_group(self, name, targets):
        return self._post("groups/", {
            "name": name,
            "targets": [{"email": t["email"], "first_name": t.get("first_name", ""),
                         "last_name": t.get("last_name", "")} for t in targets],
        })


def analyze_campaign_results(results):
    """分析钓鱼活动结果以获取指标数据。"""
    stats = {"total": 0, "sent": 0, "opened": 0, "clicked": 0, "submitted": 0, "reported": 0}
    for r in results:
        stats["total"] += 1
        status = r.get("status", "").lower()
        if status == "email sent":
            stats["sent"] += 1
        elif status == "email opened":
            stats["opened"] += 1
        elif status == "clicked link":
            stats["clicked"] += 1
        elif status == "submitted data":
            stats["submitted"] += 1
    if stats["sent"] > 0:
        stats["open_rate"] = round(stats["opened"] / stats["sent"] * 100, 1)
        stats["click_rate"] = round(stats["clicked"] / stats["sent"] * 100, 1)
        stats["submit_rate"] = round(stats["submitted"] / stats["sent"] * 100, 1)
    return stats


def generate_pretext_scenarios():
    """生成用于测试的社会工程学预设话术场景。"""
    return [
        {
            "scenario": "IT 密码重置",
            "pretext": "IT 部门因安全事件要求立即重置密码",
            "vector": "email",
            "urgency": "high",
            "success_indicator": "用户点击链接并输入凭证",
        },
        {
            "scenario": "CEO 电汇请求",
            "pretext": "CEO 要求为保密收购紧急进行电汇转账",
            "vector": "email",
            "urgency": "high",
            "success_indicator": "用户发起转账或透露银行信息",
        },
        {
            "scenario": "供应商发票",
            "pretext": "已知供应商发送含变更付款信息的最新发票",
            "vector": "email",
            "urgency": "medium",
            "success_indicator": "用户打开附件或点击付款链接",
        },
        {
            "scenario": "物理尾随跟入",
            "pretext": "手持剪贴板的承包商请求进入大楼",
            "vector": "physical",
            "urgency": "low",
            "success_indicator": "员工未核验工牌便为其开门",
        },
    ]


def run_assessment(base_url=None, api_key=None, campaign_id=None):
    """执行社会工程学评估分析。"""
    print(f"\n{'='*60}")
    print(f"  社会工程学渗透测试")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    if base_url and api_key:
        client = GoPhishClient(base_url, api_key)
        campaigns = client.list_campaigns()
        print(f"--- 活动（共 {len(campaigns)} 个）---")
        for c in campaigns[:5]:
            print(f"  {c['name']}: {c['status']}")

        if campaign_id:
            results = client.get_campaign_results(campaign_id)
            stats = analyze_campaign_results(results)
            print(f"\n--- 活动指标 ---")
            for k, v in stats.items():
                print(f"  {k}: {v}")

    scenarios = generate_pretext_scenarios()
    print(f"\n--- 预设话术场景（共 {len(scenarios)} 个）---")
    for s in scenarios:
        print(f"  [{s['urgency'].upper()}] {s['scenario']}：{s['vector']}")

    return {"scenarios": scenarios}


def main():
    parser = argparse.ArgumentParser(description="社会工程学渗透测试代理")
    parser.add_argument("--gophish-url", help="GoPhish 服务器 URL")
    parser.add_argument("--api-key", help="GoPhish API 密钥")
    parser.add_argument("--campaign-id", type=int, help="用于查询结果的活动 ID")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_assessment(args.gophish_url, args.api_key, args.campaign_id)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

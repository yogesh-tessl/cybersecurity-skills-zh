#!/usr/bin/env python3
"""
Saviynt 访问重认证活动管理器

通过 Saviynt REST API 管理访问重认证活动，
跟踪活动进度，并生成合规报告。

依赖:
    pip install requests pandas
"""

import json
import logging
import sys
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:
    print("[ERROR] 需要 requests: pip install requests")
    sys.exit(1)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("saviynt_recert")


class SaviyntCampaignManager:
    """管理 Saviynt 访问重认证活动。"""

    def __init__(self, base_url, username, password):
        self.base_url = base_url.rstrip("/")
        self.token = self._authenticate(username, password)

    def _authenticate(self, username, password):
        """认证并获取 API 令牌。"""
        resp = requests.post(
            f"{self.base_url}/ECM/api/login",
            json={"username": username, "password": password},
        )
        resp.raise_for_status()
        token = resp.json().get("access_token")
        if not token:
            raise Exception("认证失败：未返回令牌")
        logger.info("已认证至 Saviynt EIC")
        return token

    def _api_call(self, method, endpoint, json_data=None):
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        url = f"{self.base_url}{endpoint}"
        resp = requests.request(method, url, headers=headers, json=json_data)
        resp.raise_for_status()
        return resp.json()

    def create_campaign(self, name, campaign_type, certifier_type,
                         due_days=14, scope=None):
        """创建新的认证活动。"""
        due_date = (datetime.now(timezone.utc) + timedelta(days=due_days)).strftime(
            "%Y-%m-%d"
        )
        payload = {
            "campaignname": name,
            "campaigntype": campaign_type,  # UserManager、EntitlementOwner、Application
            "certifier": certifier_type,
            "duedate": due_date,
            "reminderdays": "7,10,13",
            "autorevoke": True,
            "autorevokedays": due_days + 1,
            "status": "New",
        }
        if scope:
            payload["scope"] = scope

        result = self._api_call("POST", "/ECM/api/v5/createCampaign", payload)
        campaign_id = result.get("campaignId")
        logger.info(f"活动已创建: {name}（ID: {campaign_id}）")
        return result

    def launch_campaign(self, campaign_id):
        """启动现有活动，向认证人发送通知。"""
        result = self._api_call(
            "POST", "/ECM/api/v5/launchCampaign",
            {"campaignId": campaign_id}
        )
        logger.info(f"活动 {campaign_id} 已启动")
        return result

    def get_campaign_status(self, campaign_id):
        """获取活动进度和统计信息。"""
        result = self._api_call(
            "GET", f"/ECM/api/v5/getCampaignDetails?campaignId={campaign_id}"
        )
        return {
            "campaign_id": campaign_id,
            "name": result.get("campaignname"),
            "status": result.get("status"),
            "total_items": result.get("totalLineItems", 0),
            "certified": result.get("certifiedCount", 0),
            "revoked": result.get("revokedCount", 0),
            "pending": result.get("pendingCount", 0),
            "completion_pct": result.get("completionPercentage", 0),
            "due_date": result.get("duedate"),
        }

    def get_all_campaigns(self, status=None):
        """列出所有认证活动。"""
        params = {}
        if status:
            params["status"] = status
        result = self._api_call("GET", "/ECM/api/v5/getCampaigns")
        campaigns = result.get("campaigns", [])
        if status:
            campaigns = [c for c in campaigns if c.get("status") == status]
        return campaigns

    def get_certification_items(self, campaign_id, status_filter=None):
        """获取活动的单个认证条目。"""
        result = self._api_call(
            "POST", "/ECM/api/v5/getCertificationDetails",
            {"campaignId": campaign_id, "max": 1000}
        )
        items = result.get("certifications", [])
        if status_filter:
            items = [i for i in items if i.get("status") == status_filter]
        return items

    def generate_compliance_report(self, campaign_id):
        """为已完成的活动生成合规就绪报告。"""
        status = self.get_campaign_status(campaign_id)
        items = self.get_certification_items(campaign_id)

        certified_items = [i for i in items if i.get("decision") == "Certify"]
        revoked_items = [i for i in items if i.get("decision") == "Revoke"]
        pending_items = [i for i in items if not i.get("decision")]

        report = {
            "report_title": "访问重认证合规报告",
            "campaign_name": status.get("name"),
            "campaign_id": campaign_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "metrics": {
                "total_items_reviewed": status["total_items"],
                "certified": status["certified"],
                "revoked": status["revoked"],
                "pending": status["pending"],
                "completion_rate": f"{status['completion_pct']}%",
                "certification_rate": (
                    f"{(status['certified'] / status['total_items'] * 100):.1f}%"
                    if status["total_items"] else "N/A"
                ),
                "revocation_rate": (
                    f"{(status['revoked'] / status['total_items'] * 100):.1f}%"
                    if status["total_items"] else "N/A"
                ),
            },
            "findings": [],
        }

        if pending_items:
            report["findings"].append({
                "severity": "High",
                "finding": f"{len(pending_items)} 个条目在截止日期前未审核",
                "action": "需要自动撤销或人工跟进",
            })

        revoke_rate = status["revoked"] / status["total_items"] if status["total_items"] else 0
        if revoke_rate > 0.20:
            report["findings"].append({
                "severity": "Medium",
                "finding": f"高撤销率（{revoke_rate:.0%}）表明存在过度授权",
                "action": "审查配置策略和角色定义",
            })

        return report


class RecertificationScheduler:
    """根据合规需求安排定期认证活动。"""

    def __init__(self):
        self.schedules = []

    def add_schedule(self, name, frequency_days, campaign_type,
                      certifier_type, scope=None):
        """添加定期认证计划。"""
        self.schedules.append({
            "name": name,
            "frequency_days": frequency_days,
            "campaign_type": campaign_type,
            "certifier_type": certifier_type,
            "scope": scope,
            "last_run": None,
        })

    def get_due_campaigns(self):
        """检查哪些活动已到期需要运行。"""
        now = datetime.now(timezone.utc)
        due = []
        for schedule in self.schedules:
            if schedule["last_run"] is None:
                due.append(schedule)
            else:
                next_run = schedule["last_run"] + timedelta(days=schedule["frequency_days"])
                if now >= next_run:
                    due.append(schedule)
        return due

    def export_schedule(self, output_path):
        """导出认证计划以供文档记录。"""
        with open(output_path, "w") as f:
            json.dump({
                "schedules": self.schedules,
                "exported_at": datetime.now(timezone.utc).isoformat(),
            }, f, indent=2, default=str)
        logger.info(f"计划已导出至 {output_path}")


if __name__ == "__main__":
    print("=" * 60)
    print("Saviynt 访问重认证活动管理器")
    print("=" * 60)
    print()
    print("用法:")
    print("  mgr = SaviyntCampaignManager('https://tenant.saviyntcloud.com',")
    print("      'admin', 'password')")
    print("  mgr.create_campaign('Q1 评审', 'UserManager', 'Manager')")
    print("  mgr.launch_campaign(campaign_id)")
    print("  report = mgr.generate_compliance_report(campaign_id)")

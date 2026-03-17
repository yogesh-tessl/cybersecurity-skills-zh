#!/usr/bin/env python3
"""通过 REST API 管理 Saviynt 访问重认证活动的代理。"""

import requests
import json
import argparse
from datetime import datetime, timezone
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def authenticate(base_url, username, password):
    """向 Saviynt EIC 进行认证并获取 OAuth 令牌。"""
    url = f"{base_url}/ECM/api/login"
    payload = {"username": username, "password": password}
    resp = requests.post(url, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    token = resp.json().get("access_token")
    print(f"[*] 已认证到 Saviynt EIC")
    return {"Authorization": f"Bearer {token}"}


def list_campaigns(base_url, headers, status="active"):
    """列出认证活动。"""
    url = f"{base_url}/ECM/api/v5/listCertification"
    payload = {"certificationstatus": status, "max": 50, "offset": 0}
    resp = requests.post(url, headers=headers, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    campaigns = resp.json().get("certifications", [])
    print(f"\n[*] 活动（{status}）: {len(campaigns)}")
    for c in campaigns:
        print(f"  {c.get('certificationname')} - 认证员: {c.get('certifier', 'N/A')} "
              f"| 截止: {c.get('duedate', 'N/A')}")
    return campaigns


def get_campaign_details(base_url, headers, cert_key):
    """获取活动状态详情，包括项目数量。"""
    url = f"{base_url}/ECM/api/v5/getCertificationDetails"
    payload = {"certkey": cert_key}
    resp = requests.post(url, headers=headers, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    details = resp.json()
    total = details.get("totalitems", 0)
    certified = details.get("certifieditems", 0)
    revoked = details.get("revokeditems", 0)
    pending = total - certified - revoked
    print(f"\n[*] 活动 {cert_key}: 总计={total}, 已认证={certified}, "
          f"已撤销={revoked}, 待处理={pending}")
    return details


def get_pending_items(base_url, headers, cert_key, max_items=100):
    """获取认证活动中待审查的项目。"""
    url = f"{base_url}/ECM/api/v5/getCertificationItems"
    payload = {"certkey": cert_key, "status": "pending", "max": max_items, "offset": 0}
    resp = requests.post(url, headers=headers, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    items = resp.json().get("certificationitems", [])
    print(f"\n[*] 待处理项目: {len(items)}")
    high_risk = [i for i in items if i.get("risk_score", 0) > 7]
    print(f"  高风险项目（评分 > 7）: {len(high_risk)}")
    for i in high_risk[:10]:
        print(f"  [!] {i.get('username')} - {i.get('entitlement_value')} "
              f"（风险: {i.get('risk_score')}）")
    return items


def certify_items(base_url, headers, cert_key, item_ids, action="certify"):
    """认证或撤销活动中的项目。"""
    url = f"{base_url}/ECM/api/v5/certifyItems"
    payload = {"certkey": cert_key, "itemids": item_ids, "action": action,
               "comments": f"由重认证代理自动{action}"}
    resp = requests.post(url, headers=headers, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    print(f"[*] 已在活动 {cert_key} 中对 {len(item_ids)} 个项目执行 {action}")
    return resp.json()


def check_overdue_campaigns(base_url, headers):
    """查找已超过截止日期的活动。"""
    url = f"{base_url}/ECM/api/v5/listCertification"
    payload = {"certificationstatus": "active", "max": 200, "offset": 0}
    resp = requests.post(url, headers=headers, json=payload, verify=False, timeout=30)
    resp.raise_for_status()
    campaigns = resp.json().get("certifications", [])
    now = datetime.now(timezone.utc)
    overdue = []
    for c in campaigns:
        due = c.get("duedate", "")
        if due:
            try:
                due_dt = datetime.fromisoformat(due.replace("Z", "+00:00"))
                if due_dt < now:
                    overdue.append({"name": c.get("certificationname"),
                                    "due": due, "certifier": c.get("certifier")})
            except ValueError:
                pass
    print(f"\n[*] 已逾期的活动: {len(overdue)}")
    for o in overdue:
        print(f"  [!] {o['name']}（截止: {o['due']}, 认证员: {o['certifier']}）")
    return overdue


def generate_report(campaigns, overdue, output_path):
    """生成重认证状态报告。"""
    report = {"report_date": datetime.now(timezone.utc).isoformat(),
              "active_campaigns": len(campaigns), "overdue_campaigns": len(overdue),
              "campaigns": campaigns[:50], "overdue": overdue}
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 报告已保存至 {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Saviynt 访问重认证代理")
    parser.add_argument("action", choices=["list", "details", "pending", "overdue", "full-audit"])
    parser.add_argument("--url", required=True, help="Saviynt EIC 基础 URL")
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--cert-key", help="认证活动密钥")
    parser.add_argument("-o", "--output", default="recert_report.json")
    args = parser.parse_args()

    headers = authenticate(args.url, args.username, args.password)
    if args.action == "list":
        list_campaigns(args.url, headers)
    elif args.action == "details" and args.cert_key:
        get_campaign_details(args.url, headers, args.cert_key)
    elif args.action == "pending" and args.cert_key:
        get_pending_items(args.url, headers, args.cert_key)
    elif args.action == "overdue":
        check_overdue_campaigns(args.url, headers)
    elif args.action == "full-audit":
        campaigns = list_campaigns(args.url, headers)
        overdue = check_overdue_campaigns(args.url, headers)
        generate_report(campaigns, overdue, args.output)


if __name__ == "__main__":
    main()

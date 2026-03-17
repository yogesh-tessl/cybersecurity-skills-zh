#!/usr/bin/env python3
"""使用 azure-mgmt-security 的 Azure Defender for Cloud 安全态势 Agent。"""

import json
import sys
import argparse
from datetime import datetime

try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.security import SecurityCenter
    from azure.mgmt.resource import SubscriptionClient
except ImportError:
    print("请安装: pip install azure-identity azure-mgmt-security azure-mgmt-resource")
    sys.exit(1)


def get_security_client(subscription_id):
    """创建 Azure Security Center 客户端。"""
    credential = DefaultAzureCredential()
    return SecurityCenter(credential, subscription_id)


def list_subscriptions():
    """列出可用的 Azure 订阅。"""
    credential = DefaultAzureCredential()
    sub_client = SubscriptionClient(credential)
    return [{"id": s.subscription_id, "name": s.display_name, "state": s.state}
            for s in sub_client.subscriptions.list()]


def get_secure_score(client):
    """获取当前安全评分。"""
    scores = []
    for score in client.secure_scores.list():
        scores.append({
            "name": score.display_name,
            "current": score.current.score,
            "max": score.max_score,
            "percentage": round(score.current.score / max(score.max_score, 1) * 100, 1),
            "weight": score.weight,
        })
    return scores


def get_security_assessments(client, subscription_id):
    """列出所有不健康的安全评估（建议）。"""
    scope = f"/subscriptions/{subscription_id}"
    assessments = []
    for a in client.assessments.list(scope=scope):
        status = a.status
        if status and status.code and status.code.lower() == "unhealthy":
            assessments.append({
                "name": a.display_name,
                "status": status.code,
                "severity": a.metadata.severity if a.metadata else "未知",
                "category": a.metadata.category if a.metadata else "未知",
                "description": a.metadata.description if a.metadata else "",
            })
    return assessments


def get_pricing_tiers(client):
    """检查已启用的 Defender 计划。"""
    plans = []
    for p in client.pricings.list().value:
        plans.append({
            "name": p.name,
            "tier": p.pricing_tier,
            "sub_plan": getattr(p, "sub_plan", None),
        })
    return plans


def get_security_alerts(client):
    """获取活跃安全告警。"""
    alerts = []
    for alert in client.alerts.list():
        if alert.status == "Active":
            alerts.append({
                "name": alert.alert_display_name,
                "severity": alert.severity,
                "status": alert.status,
                "time": str(alert.time_generated_utc),
                "description": alert.description[:200] if alert.description else "",
                "tactics": list(alert.intent) if alert.intent else [],
            })
    return sorted(alerts, key=lambda x: {"High": 0, "Medium": 1, "Low": 2}.get(x["severity"], 3))


def get_regulatory_compliance(client):
    """检查监管合规标准状态。"""
    standards = []
    try:
        for std in client.regulatory_compliance_standards.list():
            standards.append({
                "name": std.name,
                "state": std.state,
                "passed": std.passed_controls,
                "failed": std.failed_controls,
                "skipped": std.skipped_controls,
            })
    except Exception as e:
        standards.append({"error": str(e)})
    return standards


def get_jit_policies(client, resource_group=None):
    """列出 Just-In-Time 虚拟机访问策略。"""
    policies = []
    try:
        if resource_group:
            jit_list = client.jit_network_access_policies.list_by_resource_group(resource_group)
        else:
            jit_list = client.jit_network_access_policies.list()
        for p in jit_list:
            policies.append({
                "name": p.name,
                "vm_count": len(p.virtual_machines) if p.virtual_machines else 0,
                "provisioning_state": p.provisioning_state,
            })
    except Exception as e:
        policies.append({"error": str(e)})
    return policies


def run_defender_audit(subscription_id):
    """运行完整的 Defender for Cloud 审计。"""
    client = get_security_client(subscription_id)

    print(f"\n{'='*60}")
    print(f"  MICROSOFT DEFENDER FOR CLOUD 审计")
    print(f"  订阅: {subscription_id}")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    plans = get_pricing_tiers(client)
    print(f"--- DEFENDER 计划 ---")
    for p in plans:
        tier_icon = "[已开启]" if p["tier"] == "Standard" else "[已关闭]"
        print(f"  {tier_icon} {p['name']}: {p['tier']}"
              f"{' (' + p['sub_plan'] + ')' if p['sub_plan'] else ''}")

    scores = get_secure_score(client)
    print(f"\n--- 安全评分 ---")
    for s in scores:
        bar = "#" * int(s["percentage"] / 2)
        print(f"  {s['name']}: {s['current']}/{s['max']} ({s['percentage']}%) {bar}")

    assessments = get_security_assessments(client, subscription_id)
    sev_counts = {}
    for a in assessments:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1
    print(f"\n--- 不健康的建议（{len(assessments)} 条）---")
    for sev in ["High", "Medium", "Low"]:
        print(f"  {sev}: {sev_counts.get(sev, 0)}")
    for a in assessments[:5]:
        print(f"  [{a['severity']}] {a['name']}")

    alerts = get_security_alerts(client)
    print(f"\n--- 活跃告警（{len(alerts)} 条）---")
    for a in alerts[:5]:
        print(f"  [{a['severity']}] {a['name']} ({a['time']})")

    compliance = get_regulatory_compliance(client)
    print(f"\n--- 监管合规 ---")
    for c in compliance:
        if "error" not in c:
            print(f"  {c['name']}: {c['state']} (通过:{c['passed']} 失败:{c['failed']} 跳过:{c['skipped']})")

    print(f"\n{'='*60}\n")
    return {"plans": plans, "scores": scores, "assessments_count": len(assessments),
            "alerts_count": len(alerts), "compliance": compliance}


def main():
    parser = argparse.ArgumentParser(description="Azure Defender for Cloud Agent")
    parser.add_argument("--subscription", required=True, help="Azure 订阅 ID")
    parser.add_argument("--audit", action="store_true", help="运行完整审计")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.audit:
        report = run_defender_audit(args.subscription)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"[+] 报告已保存至 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

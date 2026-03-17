#!/usr/bin/env python3
"""监控和管理 Microsoft Defender for Cloud 安全态势的代理。"""

import subprocess
import json
import sys
import argparse
from datetime import datetime


def run_az_command(args_list):
    """执行 Azure CLI 命令并返回解析后的 JSON 输出。"""
    cmd = ["az"] + args_list + ["--output", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            print(f"  [-] 错误: {result.stderr.strip()}")
            return None
        return json.loads(result.stdout) if result.stdout.strip() else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        print(f"  [-] 命令失败: {e}")
        return None


def get_defender_plans():
    """列出所有 Defender for Cloud 定价计划及其状态。"""
    print("[*] 正在检查 Defender for Cloud 计划状态...")
    plans = run_az_command(["security", "pricing", "list"])
    if not plans:
        return []
    enabled = []
    for plan in plans:
        tier = plan.get("pricingTier", "Free")
        name = plan.get("name", "Unknown")
        sub_plan = plan.get("subPlan", "")
        status = "已启用" if tier == "Standard" else "免费"
        indicator = "[+]" if tier == "Standard" else "[-]"
        sub_info = f" ({sub_plan})" if sub_plan else ""
        print(f"  {indicator} {name}: {status}{sub_info}")
        if tier == "Standard":
            enabled.append({"name": name, "tier": tier, "subPlan": sub_plan})
    print(f"[*] {len(plans)} 个计划中共 {len(enabled)} 个已启用")
    return enabled


def get_secure_score():
    """获取所有订阅的当前安全分数（Secure Score）。"""
    print("\n[*] 正在获取安全分数...")
    scores = run_az_command(["security", "secure-score", "list"])
    if not scores:
        return {}
    for score in scores:
        current = score.get("current", 0)
        maximum = score.get("max", 0)
        pct = round((current / maximum * 100), 1) if maximum > 0 else 0
        print(f"  分数: {current}/{maximum} ({pct}%)")
    return scores


def get_security_assessments(severity_filter=None):
    """列出安全评估及其健康状态。"""
    print("\n[*] 正在获取安全评估...")
    assessments = run_az_command(["security", "assessment", "list"])
    if not assessments:
        return []
    unhealthy = []
    for a in assessments:
        props = a.get("properties", {})
        status = props.get("status", {}).get("code", "")
        if status == "Unhealthy":
            sev = props.get("metadata", {}).get("severity", "Unknown")
            display = props.get("displayName", "Unknown")
            if severity_filter and sev.lower() != severity_filter.lower():
                continue
            unhealthy.append({"name": display, "severity": sev, "status": status})
            print(f"  [{sev.upper()}] {display}")
    print(f"[*] 发现 {len(unhealthy)} 个不健康的评估项")
    return unhealthy


def get_security_alerts(days=7):
    """从 Defender for Cloud 获取最近的安全告警。"""
    print(f"\n[*] 正在获取安全告警（最近 {days} 天）...")
    alerts = run_az_command(["security", "alert", "list"])
    if not alerts:
        return []
    severity_counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    active_alerts = []
    for alert in alerts:
        props = alert.get("properties", {})
        status = props.get("status", "")
        if status in ("Active", "InProgress"):
            sev = props.get("severity", "Unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            active_alerts.append({
                "name": props.get("alertDisplayName", "Unknown"),
                "severity": sev,
                "status": status,
                "timestamp": props.get("timeGeneratedUtc", ""),
            })
    for sev, count in severity_counts.items():
        if count > 0:
            print(f"  [{sev}] {count} 个告警")
    return active_alerts


def check_security_contacts():
    """验证用于告警通知的安全联系人配置。"""
    print("\n[*] 正在检查安全联系人配置...")
    contacts = run_az_command(["security", "contact", "list"])
    if not contacts:
        print("  [!] 未配置安全联系人")
        return False
    for contact in contacts:
        email = contact.get("email", "未设置")
        alerts = contact.get("alertNotifications", "off")
        print(f"  邮箱: {email} | 告警通知: {alerts}")
    return True


def check_auto_provisioning():
    """检查安全代理的自动预配设置。"""
    print("\n[*] 正在检查自动预配设置...")
    settings = run_az_command(["security", "auto-provisioning-setting", "list"])
    if not settings:
        return []
    for s in settings:
        name = s.get("name", "Unknown")
        auto_prov = s.get("autoProvision", "Off")
        indicator = "[+]" if auto_prov == "On" else "[-]"
        print(f"  {indicator} {name}: {auto_prov}")
    return settings


def generate_posture_report(output_path):
    """生成综合安全态势报告。"""
    print("[*] 正在生成安全态势报告...")
    report = {
        "report_date": datetime.now().isoformat(),
        "defender_plans": get_defender_plans(),
        "secure_score": get_secure_score(),
        "unhealthy_assessments": get_security_assessments(),
        "active_alerts": get_security_alerts(),
        "contacts_configured": check_security_contacts(),
        "auto_provisioning": check_auto_provisioning(),
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] 报告已保存到 {output_path}")
    return report


def main():
    parser = argparse.ArgumentParser(description="Microsoft Defender for Cloud 安全代理")
    parser.add_argument("action", choices=["plans", "score", "assessments", "alerts",
                                           "contacts", "auto-provision", "full-report"])
    parser.add_argument("--severity", choices=["high", "medium", "low"], help="按严重级别过滤")
    parser.add_argument("--days", type=int, default=7, help="告警回溯天数")
    parser.add_argument("-o", "--output", default="defender_report.json")
    args = parser.parse_args()

    if args.action == "plans":
        get_defender_plans()
    elif args.action == "score":
        get_secure_score()
    elif args.action == "assessments":
        get_security_assessments(args.severity)
    elif args.action == "alerts":
        get_security_alerts(args.days)
    elif args.action == "contacts":
        check_security_contacts()
    elif args.action == "auto-provision":
        check_auto_provisioning()
    elif args.action == "full-report":
        generate_posture_report(args.output)


if __name__ == "__main__":
    main()

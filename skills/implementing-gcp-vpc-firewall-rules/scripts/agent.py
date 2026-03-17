#!/usr/bin/env python3
"""GCP VPC 防火墙规则审计和管理 Agent。"""

import json
import sys
import argparse
from datetime import datetime

try:
    from google.cloud import compute_v1
    from google.api_core.exceptions import GoogleAPIError
except ImportError:
    print("请安装: pip install google-cloud-compute")
    sys.exit(1)


def get_firewall_client():
    """创建 GCP Compute Engine 防火墙客户端。"""
    return compute_v1.FirewallsClient()


def list_firewall_rules(project_id):
    """列出项目中的所有 VPC 防火墙规则。"""
    client = get_firewall_client()
    rules = []
    for rule in client.list(project=project_id):
        rules.append({
            "name": rule.name,
            "network": rule.network.split("/")[-1] if rule.network else "",
            "direction": rule.direction,
            "priority": rule.priority,
            "action": "ALLOW" if rule.allowed else "DENY",
            "source_ranges": list(rule.source_ranges) if rule.source_ranges else [],
            "destination_ranges": list(rule.destination_ranges) if rule.destination_ranges else [],
            "target_tags": list(rule.target_tags) if rule.target_tags else [],
            "allowed": [{"protocol": a.I_p_protocol,
                         "ports": list(a.ports) if a.ports else ["all"]}
                        for a in rule.allowed] if rule.allowed else [],
            "denied": [{"protocol": d.I_p_protocol,
                        "ports": list(d.ports) if d.ports else ["all"]}
                       for d in rule.denied] if rule.denied else [],
            "disabled": rule.disabled,
            "log_config_enabled": rule.log_config.enable if rule.log_config else False,
        })
    return sorted(rules, key=lambda r: r["priority"])


def find_overly_permissive_rules(project_id):
    """识别过于宽松的防火墙规则（允许 0.0.0.0/0）。"""
    rules = list_firewall_rules(project_id)
    findings = []
    for rule in rules:
        if rule["disabled"]:
            continue
        if "0.0.0.0/0" in rule.get("source_ranges", []):
            for allowed in rule.get("allowed", []):
                ports = allowed.get("ports", ["all"])
                severity = "CRITICAL" if "all" in ports or "22" in ports or "3389" in ports \
                    else "HIGH" if "80" in ports or "443" in ports else "MEDIUM"
                findings.append({
                    "rule_name": rule["name"],
                    "network": rule["network"],
                    "severity": severity,
                    "protocol": allowed["protocol"],
                    "ports": ports,
                    "issue": "源段 0.0.0.0/0 允许来自任意 IP 的流量",
                    "recommendation": "将源段限制为特定 CIDR 块",
                })
    return findings


def audit_default_rules(project_id):
    """审计默认网络防火墙规则的安全问题。"""
    rules = list_firewall_rules(project_id)
    default_issues = []
    for rule in rules:
        if "default" in rule["name"].lower():
            if "0.0.0.0/0" in rule.get("source_ranges", []) and not rule["disabled"]:
                default_issues.append({
                    "rule": rule["name"],
                    "issue": "默认规则允许来自所有来源的流量",
                    "action": "禁用或限制默认宽松规则",
                })
    return default_issues


def create_firewall_rule(project_id, name, network, direction, priority,
                         allowed_protocols, source_ranges, target_tags=None):
    """创建新的 VPC 防火墙规则。"""
    client = get_firewall_client()
    allowed = []
    for proto, ports in allowed_protocols.items():
        entry = compute_v1.Allowed()
        entry.I_p_protocol = proto
        if ports:
            entry.ports = ports
        allowed.append(entry)
    rule = compute_v1.Firewall()
    rule.name = name
    rule.network = f"projects/{project_id}/global/networks/{network}"
    rule.direction = direction
    rule.priority = priority
    rule.allowed = allowed
    rule.source_ranges = source_ranges
    if target_tags:
        rule.target_tags = target_tags
    rule.log_config = compute_v1.FirewallLogConfig(enable=True)
    try:
        operation = client.insert(project=project_id, firewall_resource=rule)
        return {"name": name, "status": "creating", "operation": operation.name}
    except GoogleAPIError as e:
        return {"name": name, "status": "error", "message": str(e)}


def delete_firewall_rule(project_id, rule_name):
    """按名称删除防火墙规则。"""
    client = get_firewall_client()
    try:
        operation = client.delete(project=project_id, firewall=rule_name)
        return {"name": rule_name, "status": "deleting", "operation": operation.name}
    except GoogleAPIError as e:
        return {"name": rule_name, "status": "error", "message": str(e)}


def check_logging_status(project_id):
    """检查哪些防火墙规则已启用日志记录。"""
    rules = list_firewall_rules(project_id)
    unlogged = [r for r in rules if not r["log_config_enabled"] and not r["disabled"]]
    logged = [r for r in rules if r["log_config_enabled"]]
    return {"logged": len(logged), "unlogged": len(unlogged),
            "unlogged_rules": [r["name"] for r in unlogged]}


def run_firewall_audit(project_id):
    """运行全面的防火墙审计。"""
    print(f"\n{'='*60}")
    print(f"  GCP VPC 防火墙审计")
    print(f"  项目: {project_id}")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    rules = list_firewall_rules(project_id)
    print(f"--- 所有规则（{len(rules)} 条）---")
    for r in rules:
        status = "已禁用" if r["disabled"] else "活跃"
        print(f"  [{r['priority']:5d}] {r['name']} ({status}) -> {r['network']}")

    findings = find_overly_permissive_rules(project_id)
    print(f"\n--- 过于宽松的规则（{len(findings)} 条）---")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule_name']}: {f['protocol']} 端口 {f['ports']}")
        print(f"    {f['recommendation']}")

    default_issues = audit_default_rules(project_id)
    print(f"\n--- 默认规则问题（{len(default_issues)} 个）---")
    for d in default_issues:
        print(f"  {d['rule']}: {d['issue']}")

    logging = check_logging_status(project_id)
    print(f"\n--- 日志记录状态 ---")
    print(f"  已启用日志的规则:    {logging['logged']}")
    print(f"  未启用日志的规则: {logging['unlogged']}")

    print(f"\n{'='*60}\n")
    return {"total_rules": len(rules), "permissive_findings": len(findings),
            "logging": logging}


def main():
    parser = argparse.ArgumentParser(description="GCP VPC 防火墙规则 Agent")
    parser.add_argument("--project", required=True, help="GCP 项目 ID")
    parser.add_argument("--audit", action="store_true", help="运行防火墙审计")
    parser.add_argument("--list", action="store_true", help="列出所有规则")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.audit:
        report = run_firewall_audit(args.project)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    elif args.list:
        rules = list_firewall_rules(args.project)
        print(json.dumps(rules, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

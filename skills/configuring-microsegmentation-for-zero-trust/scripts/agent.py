#!/usr/bin/env python3
"""用于零信任网络执行的微隔离审计代理。"""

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


def audit_aws_security_groups(session):
    """审计 AWS 安全组的微隔离合规性。"""
    import boto3
    ec2 = session.client("ec2")
    findings = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        for rule in sg.get("IpPermissions", []):
            for ip_range in rule.get("IpRanges", []):
                cidr = ip_range.get("CidrIp", "")
                if cidr == "0.0.0.0/0":
                    findings.append({
                        "sg_id": sg["GroupId"],
                        "sg_name": sg.get("GroupName", ""),
                        "port": rule.get("FromPort", "all"),
                        "cidr": cidr,
                        "severity": "HIGH",
                        "recommendation": "限制为特定 CIDR 块",
                    })
                elif "/" in cidr:
                    prefix = int(cidr.split("/")[1])
                    if prefix < 24:
                        findings.append({
                            "sg_id": sg["GroupId"],
                            "sg_name": sg.get("GroupName", ""),
                            "port": rule.get("FromPort", "all"),
                            "cidr": cidr,
                            "severity": "MEDIUM",
                            "recommendation": f"将 CIDR 从 /{prefix} 缩小至 /32 或工作负载特定范围",
                        })
    return findings


def check_illumio_workloads(base_url, api_key, org_id):
    """检查 Illumio 工作负载分段状态。"""
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        resp = requests.get(f"{base_url}/api/v2/orgs/{org_id}/workloads",
                            headers=headers, verify=False)
        resp.raise_for_status()
        workloads = resp.json()
        return [{
            "hostname": w.get("hostname", ""),
            "enforcement_mode": w.get("enforcement_mode", ""),
            "visibility_level": w.get("visibility_level", ""),
            "online": w.get("online", False),
        } for w in workloads[:20]]
    except Exception as e:
        return [{"error": str(e)}]


def generate_segmentation_policy(app_tiers):
    """生成微隔离策略建议。"""
    policies = []
    for tier in app_tiers:
        policies.append({
            "tier": tier["name"],
            "allowed_inbound": tier.get("inbound_from", []),
            "allowed_ports": tier.get("ports", []),
            "deny_default": True,
            "enforcement": "block",
        })
    return {
        "principle": "零信任 — 默认拒绝，按例外允许",
        "policies": policies,
        "example_tiers": [
            {"name": "web", "inbound_from": ["load-balancer"], "ports": [443]},
            {"name": "app", "inbound_from": ["web"], "ports": [8080]},
            {"name": "db", "inbound_from": ["app"], "ports": [5432]},
        ],
    }


def run_audit(profile=None, region="us-east-1"):
    """执行微隔离审计。"""
    import boto3
    session = boto3.Session(profile_name=profile, region_name=region)
    print(f"\n{'='*60}")
    print(f"  微隔离零信任审计")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    sg_findings = audit_aws_security_groups(session)
    print(f"--- 安全组发现结果（共 {len(sg_findings)} 个）---")
    for f in sg_findings[:15]:
        print(f"  [{f['severity']}] {f['sg_id']}（{f['sg_name']}）：端口 {f['port']} 来自 {f['cidr']}")

    policy = generate_segmentation_policy([])
    print(f"\n--- 推荐分段模型 ---")
    print(f"  原则：{policy['principle']}")
    for tier in policy["example_tiers"]:
        print(f"  {tier['name']}：允许来自 {tier['inbound_from']} 端口 {tier['ports']} 的流量")

    return {"sg_findings": sg_findings, "policy": policy}


def main():
    parser = argparse.ArgumentParser(description="微隔离审计代理")
    parser.add_argument("--profile", help="AWS CLI 配置文件")
    parser.add_argument("--region", default="us-east-1", help="AWS 区域")
    parser.add_argument("--audit", action="store_true", help="运行审计")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    if args.audit:
        report = run_audit(args.profile, args.region)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"\n[+] 报告已保存至 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

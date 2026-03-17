#!/usr/bin/env python3
"""使用 AWS WAFv2 boto3 客户端进行云 WAF 规则管理的 Agent。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("请安装 boto3: pip install boto3")
    sys.exit(1)


MANAGED_RULE_GROUPS = [
    {"vendor": "AWS", "name": "AWSManagedRulesCommonRuleSet",
     "description": "OWASP Top 10 核心保护"},
    {"vendor": "AWS", "name": "AWSManagedRulesSQLiRuleSet",
     "description": "SQL 注入保护"},
    {"vendor": "AWS", "name": "AWSManagedRulesKnownBadInputsRuleSet",
     "description": "已知恶意输入模式"},
    {"vendor": "AWS", "name": "AWSManagedRulesLinuxRuleSet",
     "description": "Linux 特定 LFI 保护"},
    {"vendor": "AWS", "name": "AWSManagedRulesBotControlRuleSet",
     "description": "机器人管理与检测"},
    {"vendor": "AWS", "name": "AWSManagedRulesATPRuleSet",
     "description": "账户接管防护"},
]


def get_waf_client(region="us-east-1", scope="REGIONAL"):
    """创建 WAFv2 客户端。"""
    return boto3.client("wafv2", region_name=region)


def create_web_acl(client, name, scope="REGIONAL", description=""):
    """创建默认允许动作的新 Web ACL。"""
    try:
        resp = client.create_web_acl(
            Name=name, Scope=scope,
            DefaultAction={"Allow": {}},
            Description=description or f"WAF ACL managed by agent - {name}",
            VisibilityConfig={
                "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                "MetricName": name.replace("-", "")},
            Rules=[])
        return {"arn": resp["Summary"]["ARN"], "id": resp["Summary"]["Id"],
                "status": "created"}
    except ClientError as e:
        return {"error": str(e)}


def add_managed_rule_group(client, acl_name, acl_id, lock_token, scope,
                           vendor, rule_group_name, priority):
    """向现有 Web ACL 添加托管规则组。"""
    try:
        acl = client.get_web_acl(Name=acl_name, Scope=scope, Id=acl_id)
        rules = acl["WebACL"]["Rules"]
        lock_token = acl["LockToken"]
        rules.append({
            "Name": rule_group_name,
            "Priority": priority,
            "Statement": {
                "ManagedRuleGroupStatement": {"VendorName": vendor, "Name": rule_group_name}},
            "OverrideAction": {"None": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                "MetricName": rule_group_name}})
        client.update_web_acl(
            Name=acl_name, Scope=scope, Id=acl_id, LockToken=lock_token,
            DefaultAction={"Allow": {}}, Rules=rules,
            VisibilityConfig=acl["WebACL"]["VisibilityConfig"])
        return {"rule_group": rule_group_name, "status": "added", "priority": priority}
    except ClientError as e:
        return {"rule_group": rule_group_name, "error": str(e)}


def create_rate_limit_rule(client, acl_name, acl_id, scope, limit=2000, priority=1):
    """创建用于 DDoS/暴力破解防护的速率限制规则。"""
    try:
        acl = client.get_web_acl(Name=acl_name, Scope=scope, Id=acl_id)
        rules = acl["WebACL"]["Rules"]
        lock_token = acl["LockToken"]
        rules.append({
            "Name": "RateLimitRule",
            "Priority": priority,
            "Statement": {"RateBasedStatement": {"Limit": limit, "AggregateKeyType": "IP"}},
            "Action": {"Block": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                "MetricName": "RateLimitRule"}})
        client.update_web_acl(
            Name=acl_name, Scope=scope, Id=acl_id, LockToken=lock_token,
            DefaultAction={"Allow": {}}, Rules=rules,
            VisibilityConfig=acl["WebACL"]["VisibilityConfig"])
        return {"rule": "RateLimitRule", "limit": limit, "status": "created"}
    except ClientError as e:
        return {"error": str(e)}


def create_geo_block_rule(client, acl_name, acl_id, scope, country_codes, priority=2):
    """为指定国家代码创建地理封锁规则。"""
    try:
        acl = client.get_web_acl(Name=acl_name, Scope=scope, Id=acl_id)
        rules = acl["WebACL"]["Rules"]
        lock_token = acl["LockToken"]
        rules.append({
            "Name": "GeoBlockRule",
            "Priority": priority,
            "Statement": {"GeoMatchStatement": {"CountryCodes": country_codes}},
            "Action": {"Block": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                "MetricName": "GeoBlockRule"}})
        client.update_web_acl(
            Name=acl_name, Scope=scope, Id=acl_id, LockToken=lock_token,
            DefaultAction={"Allow": {}}, Rules=rules,
            VisibilityConfig=acl["WebACL"]["VisibilityConfig"])
        return {"rule": "GeoBlockRule", "countries": country_codes, "status": "created"}
    except ClientError as e:
        return {"error": str(e)}


def list_web_acls(client, scope="REGIONAL"):
    """列出所有 Web ACL。"""
    try:
        resp = client.list_web_acls(Scope=scope)
        return [{"name": acl["Name"], "id": acl["Id"], "arn": acl["ARN"]}
                for acl in resp.get("WebACLs", [])]
    except ClientError as e:
        return [{"error": str(e)}]


def get_sampled_requests(client, acl_arn, rule_metric, scope="REGIONAL", max_items=100):
    """获取 WAF 规则分析的采样请求。"""
    try:
        resp = client.get_sampled_requests(
            WebAclArn=acl_arn, RuleMetricName=rule_metric, Scope=scope,
            TimeWindow={"StartTime": datetime.utcnow().replace(hour=0, minute=0),
                        "EndTime": datetime.utcnow()},
            MaxItems=max_items)
        return [{"action": r["Action"], "uri": r["Request"]["URI"],
                 "method": r["Request"]["Method"],
                 "country": r["Request"].get("Country", ""),
                 "source_ip": r["Request"]["ClientIP"]}
                for r in resp.get("SampledRequests", [])]
    except ClientError as e:
        return [{"error": str(e)}]


def run_waf_audit(region="us-east-1", scope="REGIONAL"):
    """运行 WAF 配置审计。"""
    client = get_waf_client(region, scope)

    print(f"\n{'='*60}")
    print(f"  AWS WAF 配置审计")
    print(f"  区域: {region} | 范围: {scope}")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    acls = list_web_acls(client, scope)
    print(f"--- Web ACL（{len(acls)} 个）---")
    for acl in acls:
        if "error" in acl:
            print(f"  错误: {acl['error']}")
            continue
        print(f"  {acl['name']} ({acl['id']})")
        try:
            detail = client.get_web_acl(Name=acl["name"], Scope=scope, Id=acl["id"])
            rules = detail["WebACL"]["Rules"]
            print(f"    规则数: {len(rules)}")
            for r in rules:
                print(f"      [{r['Priority']}] {r['Name']}")
        except ClientError:
            pass

    print(f"\n--- 可用的托管规则组 ---")
    for mrg in MANAGED_RULE_GROUPS:
        print(f"  {mrg['name']}: {mrg['description']}")

    print(f"\n{'='*60}\n")
    return {"acls": acls}


def main():
    parser = argparse.ArgumentParser(description="云 WAF 规则 Agent")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--scope", default="REGIONAL", choices=["REGIONAL", "CLOUDFRONT"])
    parser.add_argument("--audit", action="store_true", help="审计 WAF 配置")
    parser.add_argument("--create-acl", help="创建指定名称的新 Web ACL")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.audit:
        report = run_waf_audit(args.region, args.scope)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    elif args.create_acl:
        client = get_waf_client(args.region, args.scope)
        result = create_web_acl(client, args.create_acl, args.scope)
        print(json.dumps(result, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

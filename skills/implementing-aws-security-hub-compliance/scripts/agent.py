#!/usr/bin/env python3
"""具有自动修复功能的 AWS Security Hub 合规监控 Agent。"""

import json
import sys
import argparse
from datetime import datetime
from collections import Counter

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("请安装 boto3: pip install boto3")
    sys.exit(1)


def get_clients(region="us-east-1"):
    """创建 Security Hub 和 S3 客户端。"""
    return (boto3.client("securityhub", region_name=region),
            boto3.client("s3", region_name=region))


def get_compliance_findings(hub_client, standard_filter=None, max_results=100):
    """获取失败的合规发现结果，可选按标准过滤。"""
    filters = {
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
    }
    if standard_filter:
        filters["GeneratorId"] = [{"Value": standard_filter, "Comparison": "PREFIX"}]
    try:
        resp = hub_client.get_findings(
            Filters=filters,
            SortCriteria=[{"Field": "SeverityNormalized", "SortOrder": "desc"}],
            MaxResults=max_results)
        return resp.get("Findings", [])
    except ClientError as e:
        print(f"[!] 获取发现结果时出错: {e}")
        return []


def analyze_compliance_gaps(findings):
    """分析发现结果，按控制项和账户识别合规差距。"""
    by_control = Counter()
    by_severity = Counter()
    by_account = Counter()
    control_details = {}
    for f in findings:
        title = f.get("Title", "未知")
        severity = f["Severity"]["Label"]
        account = f.get("AwsAccountId", "未知")
        by_control[title] += 1
        by_severity[severity] += 1
        by_account[account] += 1
        if title not in control_details:
            control_details[title] = {
                "severity": severity,
                "generator": f.get("GeneratorId", ""),
                "accounts": set(),
                "resource_types": set(),
            }
        control_details[title]["accounts"].add(account)
        for r in f.get("Resources", []):
            control_details[title]["resource_types"].add(r.get("Type", ""))
    for k in control_details:
        control_details[k]["accounts"] = list(control_details[k]["accounts"])
        control_details[k]["resource_types"] = list(control_details[k]["resource_types"])
    return {"by_control": dict(by_control.most_common(20)),
            "by_severity": dict(by_severity), "by_account": dict(by_account.most_common(10)),
            "control_details": control_details}


def remediate_s3_public_access(s3_client, bucket_name):
    """阻止 S3 存储桶的公开访问。"""
    try:
        s3_client.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        return {"bucket": bucket_name, "status": "已修复"}
    except ClientError as e:
        return {"bucket": bucket_name, "status": "错误", "message": str(e)}


def auto_remediate_findings(hub_client, s3_client, findings):
    """自动修复可安全修复的发现结果（S3 公开访问）。"""
    remediated = []
    for f in findings:
        title = f.get("Title", "").lower()
        if "s3" in title and "public" in title:
            for r in f.get("Resources", []):
                if r["Type"] == "AwsS3Bucket":
                    bucket = r["Id"].split(":::")[-1]
                    result = remediate_s3_public_access(s3_client, bucket)
                    if result["status"] == "已修复":
                        hub_client.batch_update_findings(
                            FindingIdentifiers=[{"Id": f["Id"], "ProductArn": f["ProductArn"]}],
                            Workflow={"Status": "RESOLVED"},
                            Note={"Text": "自动修复：已阻止公开访问",
                                  "UpdatedBy": "compliance-agent"})
                    remediated.append(result)
    return remediated


def create_compliance_insight(hub_client, name, group_by_attr, severity_filter=None):
    """创建用于合规跟踪的自定义 Security Hub 洞察。"""
    filters = {"ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}]}
    if severity_filter:
        filters["SeverityLabel"] = [{"Value": s, "Comparison": "EQUALS"} for s in severity_filter]
    try:
        resp = hub_client.create_insight(Name=name, Filters=filters, GroupByAttribute=group_by_attr)
        return {"insight_arn": resp["InsightArn"]}
    except ClientError as e:
        return {"error": str(e)}


def run_compliance_report(region="us-east-1"):
    """生成完整的合规报告。"""
    hub_client, s3_client = get_clients(region)

    print(f"\n{'='*60}")
    print(f"  AWS SECURITY HUB 合规报告")
    print(f"  区域: {region}")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    findings = get_compliance_findings(hub_client)
    analysis = analyze_compliance_gaps(findings)

    print(f"--- 按严重程度划分的发现结果 ---")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = analysis["by_severity"].get(sev, 0)
        bar = "#" * min(count, 40)
        print(f"  {sev:<12} {count:>4} {bar}")

    print(f"\n--- 失败控制项 TOP 排行 ---")
    for control, count in list(analysis["by_control"].items())[:10]:
        detail = analysis["control_details"].get(control, {})
        acct_count = len(detail.get("accounts", []))
        print(f"  [{count:3d}] {control[:60]}")
        print(f"        严重程度: {detail.get('severity', 'N/A')} | 账户数: {acct_count}")

    print(f"\n--- 受影响最多的账户 TOP 排行 ---")
    for acct, count in list(analysis["by_account"].items())[:5]:
        print(f"  {acct}: {count} 个失败控制项")

    print(f"\n  失败发现结果总计: {len(findings)}")
    print(f"{'='*60}\n")
    return {"findings_count": len(findings), "analysis": analysis}


def main():
    parser = argparse.ArgumentParser(description="AWS Security Hub 合规 Agent")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--audit", action="store_true", help="运行合规审计")
    parser.add_argument("--remediate", action="store_true", help="自动修复可安全修复的发现结果")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.audit:
        report = run_compliance_report(args.region)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    elif args.remediate:
        hub, s3 = get_clients(args.region)
        findings = get_compliance_findings(hub)
        results = auto_remediate_findings(hub, s3, findings)
        for r in results:
            print(f"  [{r['status']}] {r.get('bucket', '未知')}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

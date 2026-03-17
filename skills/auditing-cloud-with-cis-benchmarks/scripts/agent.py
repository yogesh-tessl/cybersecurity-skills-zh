#!/usr/bin/env python3
"""使用 boto3 根据 CIS Benchmarks 审计云基础设施的 Agent。"""

import os
import json
import argparse
from datetime import datetime

import boto3
from botocore.exceptions import ClientError


def check_root_access_keys(session):
    """CIS 1.4 - 确保 root 账户不存在访问密钥。"""
    iam = session.client("iam")
    summary = iam.get_account_summary()["SummaryMap"]
    root_keys = summary.get("AccountAccessKeysPresent", 0)
    return {"control": "1.4", "description": "Root 访问密钥", "status": "FAIL" if root_keys > 0 else "PASS", "detail": f"{root_keys} 个密钥"}


def check_root_mfa(session):
    """CIS 1.5 - 确保 root 账户启用 MFA。"""
    iam = session.client("iam")
    summary = iam.get_account_summary()["SummaryMap"]
    mfa = summary.get("AccountMFAEnabled", 0)
    return {"control": "1.5", "description": "Root MFA", "status": "PASS" if mfa else "FAIL"}


def check_password_policy(session):
    """CIS 1.8-1.11 - 确保 IAM 密码策略强度足够。"""
    iam = session.client("iam")
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        issues = []
        if policy.get("MinimumPasswordLength", 0) < 14:
            issues.append("最小长度 < 14")
        if not policy.get("RequireUppercaseCharacters"):
            issues.append("未要求大写字母")
        if not policy.get("RequireLowercaseCharacters"):
            issues.append("未要求小写字母")
        if not policy.get("RequireNumbers"):
            issues.append("未要求数字")
        if not policy.get("RequireSymbols"):
            issues.append("未要求符号")
        return {"control": "1.8-1.11", "description": "密码策略", "status": "FAIL" if issues else "PASS", "detail": issues}
    except ClientError:
        return {"control": "1.8", "description": "密码策略", "status": "FAIL", "detail": "未设置策略"}


def check_cloudtrail_multiregion(session):
    """CIS 3.1 - 确保 CloudTrail 在所有区域启用。"""
    ct = session.client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    multiregion = [t for t in trails if t.get("IsMultiRegionTrail")]
    return {"control": "3.1", "description": "CloudTrail 多区域", "status": "PASS" if multiregion else "FAIL", "detail": f"{len(multiregion)} 条多区域跟踪"}


def check_cloudtrail_log_validation(session):
    """CIS 3.2 - 确保 CloudTrail 日志文件验证已启用。"""
    ct = session.client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    no_validation = [t["Name"] for t in trails if not t.get("LogFileValidationEnabled")]
    return {"control": "3.2", "description": "日志文件验证", "status": "FAIL" if no_validation else "PASS", "detail": no_validation}


def check_s3_encryption(session):
    """CIS 2.1.1 - 确保 S3 默认加密已启用。"""
    s3 = session.client("s3")
    buckets = s3.list_buckets()["Buckets"]
    unencrypted = []
    for b in buckets:
        try:
            s3.get_bucket_encryption(Bucket=b["Name"])
        except ClientError:
            unencrypted.append(b["Name"])
    return {"control": "2.1.1", "description": "S3 默认加密", "status": "FAIL" if unencrypted else "PASS", "detail": unencrypted}


def check_vpc_flow_logs(session):
    """CIS 5.1 - 确保 VPC 流日志已启用。"""
    ec2 = session.client("ec2")
    vpcs = ec2.describe_vpcs()["Vpcs"]
    flow_logs = ec2.describe_flow_logs()["FlowLogs"]
    logged_vpcs = {fl["ResourceId"] for fl in flow_logs}
    missing = [v["VpcId"] for v in vpcs if v["VpcId"] not in logged_vpcs]
    return {"control": "5.1", "description": "VPC 流日志", "status": "FAIL" if missing else "PASS", "detail": missing}


def check_default_sg_restrictions(session):
    """CIS 5.4 - 确保默认安全组限制所有流量。"""
    ec2 = session.client("ec2")
    sgs = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    open_default = []
    for sg in sgs:
        if sg.get("IpPermissions") or sg.get("IpPermissionsEgress"):
            for rule in sg.get("IpPermissions", []):
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        open_default.append(sg["GroupId"])
    return {"control": "5.4", "description": "默认 SG 限制", "status": "FAIL" if open_default else "PASS", "detail": open_default}


def run_full_audit(session):
    """执行所有 CIS 基准检查。"""
    checks = [
        check_root_access_keys, check_root_mfa, check_password_policy,
        check_cloudtrail_multiregion, check_cloudtrail_log_validation,
        check_s3_encryption, check_vpc_flow_logs, check_default_sg_restrictions,
    ]
    results = []
    for check_fn in checks:
        result = check_fn(session)
        results.append(result)
        status_icon = "通过" if result["status"] == "PASS" else "失败"
        print(f"  [{status_icon}] {result['control']}: {result['description']}")
    return results


def main():
    parser = argparse.ArgumentParser(description="CIS Benchmark 云审计 Agent")
    parser.add_argument("--profile", default=os.getenv("AWS_PROFILE"))
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--output", default="cis_audit_report.json")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]
    print(f"[+] 正在对账户 {account} 进行 CIS Benchmark 审计")

    results = run_full_audit(session)
    passed = sum(1 for r in results if r["status"] == "PASS")
    total = len(results)
    score = int(passed / total * 100) if total else 0

    report = {
        "account": account,
        "benchmark": "CIS AWS Foundations v5.0",
        "audit_date": datetime.utcnow().isoformat(),
        "compliance_score": f"{score}%",
        "passed": passed,
        "failed": total - passed,
        "checks": results,
    }
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[+] 分数: {score}% ({passed}/{total} 通过)")
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

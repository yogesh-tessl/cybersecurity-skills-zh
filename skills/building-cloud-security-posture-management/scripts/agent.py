#!/usr/bin/env python3
"""跨 AWS/Azure/GCP 构建云安全态势管理的 Agent。"""

import os
import json
import argparse
from datetime import datetime

import boto3
from botocore.exceptions import ClientError


def check_s3_public_buckets(session):
    """检查可公开访问的 S3 存储桶。"""
    s3 = session.client("s3")
    buckets = s3.list_buckets()["Buckets"]
    findings = []
    for b in buckets:
        name = b["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)
            config = pab["PublicAccessBlockConfiguration"]
            if not all([config.get("BlockPublicAcls"), config.get("IgnorePublicAcls"),
                        config.get("BlockPublicPolicy"), config.get("RestrictPublicBuckets")]):
                findings.append({"bucket": name, "issue": "公开访问阻止配置不完整", "severity": "HIGH"})
        except ClientError:
            findings.append({"bucket": name, "issue": "未配置公开访问阻止", "severity": "HIGH"})
    return findings


def check_unencrypted_ebs(session):
    """检查未加密的 EBS 卷。"""
    ec2 = session.client("ec2")
    volumes = ec2.describe_volumes()["Volumes"]
    unencrypted = [
        {"volume_id": v["VolumeId"], "state": v["State"], "size_gb": v["Size"]}
        for v in volumes if not v.get("Encrypted")
    ]
    return unencrypted


def check_public_security_groups(session):
    """检查允许不受限制入站访问的安全组。"""
    ec2 = session.client("ec2")
    sgs = ec2.describe_security_groups()["SecurityGroups"]
    findings = []
    dangerous_ports = [22, 3389, 3306, 5432, 1433, 27017]
    for sg in sgs:
        for rule in sg.get("IpPermissions", []):
            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    from_port = rule.get("FromPort", 0)
                    to_port = rule.get("ToPort", 65535)
                    severity = "CRITICAL" if any(from_port <= p <= to_port for p in dangerous_ports) else "HIGH"
                    findings.append({
                        "sg_id": sg["GroupId"],
                        "sg_name": sg.get("GroupName"),
                        "port_range": f"{from_port}-{to_port}",
                        "source": "0.0.0.0/0",
                        "severity": severity,
                    })
    return findings


def check_iam_users_without_mfa(session):
    """检查未启用 MFA 的 IAM 用户。"""
    iam = session.client("iam")
    users = iam.list_users()["Users"]
    no_mfa = []
    for user in users:
        mfa_devices = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]
        if not mfa_devices:
            no_mfa.append({"username": user["UserName"], "created": str(user["CreateDate"])})
    return no_mfa


def check_rds_public_access(session):
    """检查具有公开可访问性的 RDS 实例。"""
    rds = session.client("rds")
    instances = rds.describe_db_instances()["DBInstances"]
    public = [
        {"instance": db["DBInstanceIdentifier"], "engine": db["Engine"], "endpoint": db.get("Endpoint", {}).get("Address", "")}
        for db in instances if db.get("PubliclyAccessible")
    ]
    return public


def check_cloudtrail_enabled(session):
    """检查是否启用了具有多区域日志记录的 CloudTrail。"""
    ct = session.client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    multiregion = [t for t in trails if t.get("IsMultiRegionTrail")]
    if not multiregion:
        return {"status": "FAIL", "detail": "未找到多区域 CloudTrail"}
    return {"status": "PASS", "trails": len(multiregion)}


def calculate_posture_score(findings_summary):
    """计算总体安全态势评分。"""
    total_checks = sum(findings_summary.values())
    if total_checks == 0:
        return 100
    critical = findings_summary.get("critical", 0)
    high = findings_summary.get("high", 0)
    medium = findings_summary.get("medium", 0)
    deductions = (critical * 15) + (high * 8) + (medium * 3)
    return max(0, 100 - deductions)


def main():
    parser = argparse.ArgumentParser(description="云安全态势管理 Agent")
    parser.add_argument("--profile", default=os.getenv("AWS_PROFILE"))
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--output", default="cspm_report.json")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]
    print(f"[+] 正在对账户 {account} 进行 CSPM 扫描")

    report = {"account": account, "scan_date": datetime.utcnow().isoformat(), "findings": {}}

    print("[+] 检查 S3 存储桶公开访问...")
    report["findings"]["s3_public"] = check_s3_public_buckets(session)
    print(f"    问题: {len(report['findings']['s3_public'])} 个")

    print("[+] 检查未加密的 EBS 卷...")
    report["findings"]["unencrypted_ebs"] = check_unencrypted_ebs(session)
    print(f"    未加密: {len(report['findings']['unencrypted_ebs'])} 个")

    print("[+] 检查公开安全组...")
    report["findings"]["public_sgs"] = check_public_security_groups(session)
    print(f"    开放规则: {len(report['findings']['public_sgs'])} 个")

    print("[+] 检查未启用 MFA 的 IAM 用户...")
    report["findings"]["no_mfa_users"] = check_iam_users_without_mfa(session)
    print(f"    无 MFA: {len(report['findings']['no_mfa_users'])} 个")

    print("[+] 检查公开 RDS 实例...")
    report["findings"]["public_rds"] = check_rds_public_access(session)
    print(f"    公开: {len(report['findings']['public_rds'])} 个")

    print("[+] 检查 CloudTrail...")
    report["findings"]["cloudtrail"] = check_cloudtrail_enabled(session)

    critical = sum(1 for f in report["findings"].get("public_sgs", []) if f.get("severity") == "CRITICAL")
    high = len(report["findings"]["s3_public"]) + len(report["findings"]["no_mfa_users"])
    medium = len(report["findings"]["unencrypted_ebs"])
    report["posture_score"] = calculate_posture_score({"critical": critical, "high": high, "medium": medium})
    print(f"\n[+] 态势评分: {report['posture_score']}/100")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

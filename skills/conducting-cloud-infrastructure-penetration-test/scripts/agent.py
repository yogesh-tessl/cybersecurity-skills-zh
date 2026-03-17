#!/usr/bin/env python3
"""使用 boto3 和 ScoutSuite 进行云基础设施渗透测试的代理。"""

import json
import sys
import argparse
import subprocess
from datetime import datetime

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("安装：pip install boto3")
    sys.exit(1)


def enumerate_public_resources(session):
    """查找 AWS 服务中的公开访问资源。"""
    findings = []
    ec2 = session.client("ec2")
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        for perm in sg.get("IpPermissions", []):
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    findings.append({
                        "type": "open_security_group",
                        "resource": sg["GroupId"],
                        "port": perm.get("FromPort", "all"),
                        "severity": "HIGH",
                    })
    s3 = session.client("s3")
    for bucket in s3.list_buckets().get("Buckets", []):
        try:
            acl = s3.get_bucket_acl(Bucket=bucket["Name"])
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                if grantee.get("URI", "").endswith("AllUsers"):
                    findings.append({
                        "type": "public_s3_bucket",
                        "resource": bucket["Name"],
                        "permission": grant["Permission"],
                        "severity": "CRITICAL",
                    })
        except ClientError:
            pass
    return findings


def check_iam_weaknesses(session):
    """审计 IAM 权限提升路径。"""
    iam = session.client("iam")
    issues = []
    for user in iam.list_users()["Users"]:
        policies = iam.list_attached_user_policies(UserName=user["UserName"])
        for pol in policies["AttachedPolicies"]:
            if pol["PolicyArn"].endswith("/AdministratorAccess"):
                issues.append({
                    "type": "admin_user",
                    "user": user["UserName"],
                    "policy": pol["PolicyName"],
                    "severity": "HIGH",
                })
        keys = iam.list_access_keys(UserName=user["UserName"])
        for key in keys["AccessKeyMetadata"]:
            if key["Status"] == "Active":
                age = (datetime.utcnow() - key["CreateDate"].replace(tzinfo=None)).days
                if age > 90:
                    issues.append({
                        "type": "stale_access_key",
                        "user": user["UserName"],
                        "key_id": key["AccessKeyId"],
                        "age_days": age,
                        "severity": "MEDIUM",
                    })
    return issues


def check_metadata_service(session):
    """检查 EC2 实例是否存在 IMDSv1（可被 SSRF 利用的元数据）。"""
    ec2 = session.client("ec2")
    vulnerable = []
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate():
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                md = inst.get("MetadataOptions", {})
                if md.get("HttpTokens") != "required":
                    vulnerable.append({
                        "type": "imdsv1_enabled",
                        "instance_id": inst["InstanceId"],
                        "state": inst["State"]["Name"],
                        "severity": "HIGH",
                    })
    return vulnerable


def run_scoutsuite_scan(provider="aws"):
    """运行 ScoutSuite 进行全面的云审计。"""
    cmd = ["scout", provider, "--no-browser", "--report-dir", "/tmp/scoutsuite-report"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        return {"status": "completed", "output": result.stdout[-500:]}
    except FileNotFoundError:
        return {"status": "error", "message": "ScoutSuite 未安装：pip install scoutsuite"}
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "message": "ScoutSuite 扫描超过 10 分钟超时"}


def run_pentest(profile=None, region="us-east-1"):
    """执行云基础设施渗透测试。"""
    session = boto3.Session(profile_name=profile, region_name=region)
    print(f"\n{'='*60}")
    print(f"  云基础设施渗透测试")
    print(f"  区域：{region} | 配置文件：{profile or 'default'}")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    public = enumerate_public_resources(session)
    print(f"--- 公开暴露（{len(public)} 个发现结果）---")
    for f in public[:10]:
        print(f"  [{f['severity']}] {f['type']}: {f['resource']}")

    iam_issues = check_iam_weaknesses(session)
    print(f"\n--- IAM 弱点（{len(iam_issues)} 个发现结果）---")
    for f in iam_issues[:10]:
        print(f"  [{f['severity']}] {f['type']}: {f.get('user', f.get('resource', 'N/A'))}")

    metadata = check_metadata_service(session)
    print(f"\n--- IMDSv1 暴露（{len(metadata)} 个实例）---")
    for f in metadata[:10]:
        print(f"  [{f['severity']}] {f['instance_id']} ({f['state']})")

    return {"public_exposure": public, "iam_issues": iam_issues, "imdsv1": metadata}


def main():
    parser = argparse.ArgumentParser(description="云基础设施渗透测试代理")
    parser.add_argument("--profile", help="AWS CLI 配置文件名")
    parser.add_argument("--region", default="us-east-1", help="AWS 区域")
    parser.add_argument("--scan", action="store_true", help="运行完整渗透测试扫描")
    parser.add_argument("--scoutsuite", action="store_true", help="运行 ScoutSuite 审计")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    if args.scoutsuite:
        report = run_scoutsuite_scan()
        print(json.dumps(report, indent=2))
    elif args.scan:
        report = run_pentest(args.profile, args.region)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"\n[+] 报告已保存至 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

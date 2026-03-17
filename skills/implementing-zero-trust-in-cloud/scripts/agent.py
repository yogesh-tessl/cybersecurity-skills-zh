#!/usr/bin/env python3
"""使用 AWS、Azure 和 GCP SDK 进行零信任云架构评估的代理。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    boto3 = None

try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.authorization import AuthorizationManagementClient
    HAS_AZURE = True
except ImportError:
    HAS_AZURE = False

try:
    from google.cloud import compute_v1
    HAS_GCP = True
except ImportError:
    HAS_GCP = False


ZERO_TRUST_PILLARS = [
    {"pillar": "Identity", "description": "对每个身份进行强认证验证",
     "checks": ["MFA 实施", "条件访问策略", "最小权限 RBAC",
                 "服务账号密钥轮换", "无密码认证"]},
    {"pillar": "Device", "description": "授权访问前验证设备态势",
     "checks": ["设备合规策略", "强制 MDM 注册",
                 "基于证书的设备身份", "操作系统补丁级别实施"]},
    {"pillar": "Network", "description": "对所有通信进行微分段和加密",
     "checks": ["VPC/VNet 分段", "服务私有端点",
                 "内部工作负载无公网 IP", "全面 TLS",
                 "身份感知代理部署"]},
    {"pillar": "Application", "description": "无需网络信任即可安全访问应用",
     "checks": ["OAuth2/OIDC 认证", "带认证的 API 网关",
                 "无 VPN 依赖访问", "运行时应用自我保护"]},
    {"pillar": "Data", "description": "在所有状态下对数据进行分类和保护",
     "checks": ["静态加密", "传输加密",
                 "数据分类标签", "DLP 策略激活"]},
    {"pillar": "Visibility", "description": "持续监控和分析",
     "checks": ["集中日志记录", "SIEM 集成",
                 "用户行为分析", "实时告警"]},
]


def assess_aws_zero_trust(region="us-east-1"):
    """评估 AWS 零信任态势。"""
    if boto3 is None:
        return {"error": "boto3 not installed"}
    findings = []

    iam = boto3.client("iam", region_name=region)
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountMFAEnabled", 0) == 0:
            findings.append({"pillar": "Identity", "check": "Root MFA",
                             "status": "FAIL", "severity": "CRITICAL",
                             "detail": "根账号未启用 MFA"})
        else:
            findings.append({"pillar": "Identity", "check": "Root MFA",
                             "status": "PASS", "detail": "根账号已启用 MFA"})
        users = iam.list_users()["Users"]
        for user in users[:20]:
            mfa = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]
            if not mfa:
                findings.append({"pillar": "Identity", "check": "User MFA",
                                 "status": "FAIL", "severity": "HIGH",
                                 "detail": f"用户 {user['UserName']} 未启用 MFA"})
    except ClientError as e:
        findings.append({"pillar": "Identity", "check": "IAM", "status": "ERROR", "detail": str(e)})

    ec2 = boto3.client("ec2", region_name=region)
    try:
        instances = ec2.describe_instances()
        for reservation in instances.get("Reservations", []):
            for inst in reservation.get("Instances", []):
                if inst.get("PublicIpAddress"):
                    findings.append({"pillar": "Network", "check": "Public IP",
                                     "status": "FAIL", "severity": "MEDIUM",
                                     "detail": f"实例 {inst['InstanceId']} 拥有公网 IP "
                                               f"{inst['PublicIpAddress']}"})
    except ClientError as e:
        findings.append({"pillar": "Network", "status": "ERROR", "detail": str(e)})

    try:
        sgs = ec2.describe_security_groups()["SecurityGroups"]
        for sg in sgs:
            for rule in sg.get("IpPermissions", []):
                for ip in rule.get("IpRanges", []):
                    if ip.get("CidrIp") == "0.0.0.0/0":
                        port = rule.get("FromPort", "all")
                        findings.append({"pillar": "Network", "check": "Security Group",
                                         "status": "FAIL", "severity": "HIGH",
                                         "detail": f"安全组 {sg['GroupId']} 端口 {port} 对 0.0.0.0/0 开放"})
    except ClientError as e:
        findings.append({"pillar": "Network", "status": "ERROR", "detail": str(e)})

    s3 = boto3.client("s3", region_name=region)
    try:
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets[:20]:
            try:
                enc = s3.get_bucket_encryption(Bucket=bucket["Name"])
                findings.append({"pillar": "Data", "check": "S3 Encryption",
                                 "status": "PASS", "detail": f"{bucket['Name']} 已加密"})
            except ClientError:
                findings.append({"pillar": "Data", "check": "S3 Encryption",
                                 "status": "FAIL", "severity": "HIGH",
                                 "detail": f"存储桶 {bucket['Name']} 未启用默认加密"})
    except ClientError as e:
        findings.append({"pillar": "Data", "status": "ERROR", "detail": str(e)})

    ct = boto3.client("cloudtrail", region_name=region)
    try:
        trails = ct.describe_trails()["trailList"]
        if trails:
            findings.append({"pillar": "Visibility", "check": "CloudTrail",
                             "status": "PASS", "detail": f"已配置 {len(trails)} 个跟踪"})
        else:
            findings.append({"pillar": "Visibility", "check": "CloudTrail",
                             "status": "FAIL", "severity": "CRITICAL",
                             "detail": "未配置 CloudTrail 跟踪"})
    except ClientError as e:
        findings.append({"pillar": "Visibility", "status": "ERROR", "detail": str(e)})

    return findings


def generate_zero_trust_scorecard(findings):
    """根据发现生成零信任成熟度评分卡。"""
    pillar_scores = {}
    for f in findings:
        pillar = f.get("pillar", "Unknown")
        if pillar not in pillar_scores:
            pillar_scores[pillar] = {"pass": 0, "fail": 0, "error": 0}
        status = f.get("status", "ERROR")
        if status == "PASS":
            pillar_scores[pillar]["pass"] += 1
        elif status == "FAIL":
            pillar_scores[pillar]["fail"] += 1
        else:
            pillar_scores[pillar]["error"] += 1

    scorecard = {}
    for pillar, counts in pillar_scores.items():
        total = counts["pass"] + counts["fail"]
        score = round(counts["pass"] / max(total, 1) * 100, 1)
        maturity = "高级" if score >= 80 else "初级" if score >= 50 else "传统"
        scorecard[pillar] = {"score": score, "maturity": maturity,
                             "passed": counts["pass"], "failed": counts["fail"]}
    return scorecard


def run_zero_trust_assessment(region="us-east-1"):
    """运行全面的零信任评估。"""
    print(f"\n{'='*60}")
    print(f"  零信任云架构评估")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    print(f"--- 零信任支柱 ---")
    for p in ZERO_TRUST_PILLARS:
        print(f"  {p['pillar']}: {p['description']}")
        for c in p["checks"]:
            print(f"    - {c}")

    print(f"\n--- AWS 评估（区域: {region}）---")
    findings = assess_aws_zero_trust(region)

    pass_count = sum(1 for f in findings if f.get("status") == "PASS")
    fail_count = sum(1 for f in findings if f.get("status") == "FAIL")
    print(f"  总检查项: {len(findings)}")
    print(f"  通过: {pass_count} | 失败: {fail_count}")

    critical = [f for f in findings if f.get("severity") == "CRITICAL"]
    high = [f for f in findings if f.get("severity") == "HIGH"]
    if critical:
        print(f"\n  严重发现 ({len(critical)}):")
        for f in critical:
            print(f"    [{f['pillar']}] {f.get('check', 'N/A')}: {f['detail']}")
    if high:
        print(f"\n  高危发现 ({len(high)}):")
        for f in high[:10]:
            print(f"    [{f['pillar']}] {f.get('check', 'N/A')}: {f['detail']}")

    scorecard = generate_zero_trust_scorecard(findings)
    print(f"\n--- 零信任评分卡 ---")
    for pillar, scores in scorecard.items():
        bar = "#" * int(scores["score"] / 5)
        print(f"  {pillar:<15} {scores['score']:>5.1f}% [{scores['maturity']}] {bar}")

    overall = round(sum(s["score"] for s in scorecard.values()) / max(len(scorecard), 1), 1)
    print(f"\n  总体零信任成熟度: {overall}%")
    maturity = "高级" if overall >= 80 else "初级" if overall >= 50 else "传统"
    print(f"  成熟度级别: {maturity}")

    print(f"\n{'='*60}\n")
    return {"findings": findings, "scorecard": scorecard, "overall_score": overall}


def main():
    parser = argparse.ArgumentParser(description="零信任云架构评估代理")
    parser.add_argument("--region", default="us-east-1", help="AWS 区域")
    parser.add_argument("--assess", action="store_true", help="运行零信任评估")
    parser.add_argument("--pillars", action="store_true", help="显示零信任支柱")
    parser.add_argument("--output", help="保存报告到 JSON 文件")
    args = parser.parse_args()

    if args.pillars:
        for p in ZERO_TRUST_PILLARS:
            print(f"\n{p['pillar']}: {p['description']}")
            for c in p["checks"]:
                print(f"  - {c}")
    elif args.assess:
        report = run_zero_trust_assessment(args.region)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"[+] 报告已保存到 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

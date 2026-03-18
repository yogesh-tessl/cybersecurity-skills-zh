#!/usr/bin/env python3
"""
AWS Macie 数据分类管理脚本（AWS Macie Data Classification Management Script）

自动化 Macie 配置、任务创建和发现结果分析。
"""

import boto3
import json
import sys
from datetime import datetime


def enable_macie(session):
    """在当前账号中启用 Macie。"""
    client = session.client('macie2')
    try:
        client.enable_macie(status='ENABLED')
        print("[+] Macie 已成功启用")
    except client.exceptions.ConflictException:
        print("[*] Macie 已处于启用状态")

    # 启用自动发现功能
    try:
        client.update_automated_discovery_configuration(status='ENABLED')
        print("[+] 自动发现已启用")
    except Exception as e:
        print(f"[!] 无法启用自动发现：{e}")


def create_classification_job(session, bucket_names, account_id, job_name=None):
    """为指定存储桶创建一次性分类任务。"""
    client = session.client('macie2')

    if not job_name:
        job_name = f"scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

    response = client.create_classification_job(
        jobType='ONE_TIME',
        name=job_name,
        s3JobDefinition={
            'bucketDefinitions': [{
                'accountId': account_id,
                'buckets': bucket_names
            }]
        },
        managedDataIdentifierSelector='ALL'
    )

    job_id = response['jobId']
    print(f"[+] 分类任务已创建：{job_id}")
    return job_id


def list_findings(session, severity=None, max_results=25):
    """列出 Macie 发现结果，可按严重性过滤。"""
    client = session.client('macie2')

    criteria = {}
    if severity:
        criteria['severity.description'] = {'eq': [severity]}

    response = client.list_findings(
        findingCriteria={'criterion': criteria} if criteria else {},
        sortCriteria={'attributeName': 'updatedAt', 'orderBy': 'DESC'},
        maxResults=max_results
    )

    finding_ids = response.get('findingIds', [])
    print(f"[+] 找到 {len(finding_ids)} 条发现结果")

    if finding_ids:
        details = client.get_findings(findingIds=finding_ids[:20])
        for finding in details.get('findings', []):
            severity_desc = finding['severity']['description']
            category = finding.get('category', 'N/A')
            title = finding.get('title', 'N/A')
            bucket = finding.get('resourcesAffected', {}).get('s3Bucket', {}).get('name', 'N/A')
            print(f"  [{severity_desc}] {title}")
            print(f"    存储桶：{bucket} | 类别：{category}")

    return finding_ids


def get_bucket_statistics(session):
    """获取所有受监控 S3 存储桶的 Macie 统计数据。"""
    client = session.client('macie2')

    response = client.describe_buckets(
        criteria={},
        maxResults=50
    )

    buckets = response.get('buckets', [])
    print(f"\n[+] 正在监控 {len(buckets)} 个 S3 存储桶：")
    print(f"{'存储桶':<40} {'加密':<15} {'公开':<10} {'共享':<10} {'对象数':<10}")
    print("-" * 85)

    for bucket in buckets:
        name = bucket.get('bucketName', 'N/A')
        encryption = bucket.get('serverSideEncryption', {}).get('type', 'NONE')
        public_access = bucket.get('publicAccess', {}).get('effectivePermission', 'NOT_PUBLIC')
        shared = bucket.get('sharedAccess', 'NOT_SHARED')
        obj_count = bucket.get('objectCount', 0)

        public_flag = "YES" if public_access == "PUBLIC" else "NO"
        shared_flag = "YES" if shared != "NOT_SHARED" else "NO"

        print(f"{name:<40} {encryption:<15} {public_flag:<10} {shared_flag:<10} {obj_count:<10}")

    return buckets


def get_usage_stats(session):
    """获取 Macie 使用统计数据。"""
    client = session.client('macie2')

    response = client.get_usage_totals()
    usage = response.get('usageTotals', [])

    print("\n[+] Macie 使用统计：")
    for item in usage:
        usage_type = item.get('type', 'N/A')
        amount = item.get('estimatedCost', 0)
        currency = item.get('currency', 'USD')
        print(f"  {usage_type}: ${amount:.2f} {currency}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="AWS Macie 管理")
    parser.add_argument("--enable", action="store_true", help="启用 Macie")
    parser.add_argument("--scan", nargs="+", help="为存储桶创建扫描任务")
    parser.add_argument("--account-id", type=str, help="AWS 账号 ID（用于扫描）")
    parser.add_argument("--findings", action="store_true", help="列出发现结果")
    parser.add_argument("--severity", type=str, choices=["Low", "Medium", "High"], help="按严重性过滤")
    parser.add_argument("--buckets", action="store_true", help="显示存储桶统计数据")
    parser.add_argument("--usage", action="store_true", help="显示使用统计数据")
    parser.add_argument("--region", type=str, default="us-east-1", help="AWS 区域")
    parser.add_argument("--profile", type=str, help="AWS 配置文件名称")

    args = parser.parse_args()

    session_kwargs = {"region_name": args.region}
    if args.profile:
        session_kwargs["profile_name"] = args.profile
    session = boto3.Session(**session_kwargs)

    if args.enable:
        enable_macie(session)
    if args.scan:
        if not args.account_id:
            sts = session.client('sts')
            args.account_id = sts.get_caller_identity()['Account']
        create_classification_job(session, args.scan, args.account_id)
    if args.findings:
        list_findings(session, severity=args.severity)
    if args.buckets:
        get_bucket_statistics(session)
    if args.usage:
        get_usage_stats(session)

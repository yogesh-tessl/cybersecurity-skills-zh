#!/usr/bin/env python3
"""
AWS GuardDuty 发现项管理脚本

列出、分析并导出 GuardDuty 发现项，用于安全运营（security operations）。
"""

import boto3
import json
import sys
from datetime import datetime
from collections import Counter


def get_detector_id(session):
    """获取当前区域的 GuardDuty 检测器 ID。"""
    client = session.client('guardduty')
    response = client.list_detectors()
    detectors = response.get('DetectorIds', [])
    if not detectors:
        print("[!] 未找到 GuardDuty 检测器，请先启用 GuardDuty。")
        return None
    return detectors[0]


def list_findings(session, severity_min=0, max_results=50):
    """按严重级别过滤并列出 GuardDuty 发现项。"""
    client = session.client('guardduty')
    detector_id = get_detector_id(session)
    if not detector_id:
        return []

    criteria = {}
    if severity_min > 0:
        criteria['severity'] = {'Gte': severity_min}

    response = client.list_findings(
        DetectorId=detector_id,
        FindingCriteria={'Criterion': criteria} if criteria else {},
        SortCriteria={'AttributeName': 'severity', 'OrderBy': 'DESC'},
        MaxResults=max_results
    )

    finding_ids = response.get('FindingIds', [])
    if not finding_ids:
        print("[+] 未找到任何发现项")
        return []

    details = client.get_findings(
        DetectorId=detector_id,
        FindingIds=finding_ids
    )

    findings = details.get('Findings', [])
    print(f"[+] 已获取 {len(findings)} 条发现项\n")

    for f in findings:
        sev = f['Severity']
        sev_label = 'HIGH' if sev >= 7 else 'MEDIUM' if sev >= 4 else 'LOW'
        print(f"  [{sev_label} {sev}] {f['Type']}")
        print(f"    账户：{f['AccountId']} | 区域：{f['Region']}")
        print(f"    描述：{f.get('Description', 'N/A')[:100]}")
        print()

    return findings


def get_findings_statistics(session):
    """获取 GuardDuty 发现项的统计摘要。"""
    client = session.client('guardduty')
    detector_id = get_detector_id(session)
    if not detector_id:
        return

    response = client.get_findings_statistics(
        DetectorId=detector_id,
        FindingStatisticTypes=['COUNT_BY_SEVERITY']
    )

    stats = response.get('FindingStatistics', {})
    severity_counts = stats.get('CountBySeverity', {})

    print("[+] GuardDuty 发现项统计：")
    for severity, count in sorted(severity_counts.items(), reverse=True):
        print(f"  严重级别 {severity}：{count} 条")


def analyze_findings(findings):
    """分析发现项的规律及主要威胁。"""
    if not findings:
        return

    type_counter = Counter(f['Type'] for f in findings)
    severity_counter = Counter(
        'HIGH' if f['Severity'] >= 7 else 'MEDIUM' if f['Severity'] >= 4 else 'LOW'
        for f in findings
    )

    print("\n[+] 发现项类型分布：")
    for finding_type, count in type_counter.most_common(10):
        print(f"  {count:3d} - {finding_type}")

    print("\n[+] 严重级别分布：")
    for level in ['HIGH', 'MEDIUM', 'LOW']:
        print(f"  {level}：{severity_counter.get(level, 0)}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="GuardDuty 发现项管理器")
    parser.add_argument("--list", action="store_true", help="列出发现项")
    parser.add_argument("--stats", action="store_true", help="显示统计信息")
    parser.add_argument("--severity", type=float, default=0, help="最低严重级别过滤")
    parser.add_argument("--max-results", type=int, default=50)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--profile", type=str)
    args = parser.parse_args()

    kwargs = {"region_name": args.region}
    if args.profile:
        kwargs["profile_name"] = args.profile
    session = boto3.Session(**kwargs)

    if args.list:
        findings = list_findings(session, args.severity, args.max_results)
        analyze_findings(findings)
    if args.stats:
        get_findings_statistics(session)

#!/usr/bin/env python3
"""
云取证调查 Agent
从 AWS 云环境收集和分析取证证据，包括
CloudTrail 日志、EC2 快照和 IAM 活动，用于事件响应。
"""

import json
import sys
from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import ClientError


def collect_cloudtrail_events(
    start_time: datetime, end_time: datetime, region: str = "us-east-1"
) -> list[dict]:
    """收集调查窗口内的 CloudTrail 管理事件。"""
    ct = boto3.client("cloudtrail", region_name=region)
    events = []

    paginator = ct.get_paginator("lookup_events")
    for page in paginator.paginate(
        StartTime=start_time,
        EndTime=end_time,
        MaxResults=50,
    ):
        for event in page.get("Events", []):
            cloud_event = json.loads(event.get("CloudTrailEvent", "{}"))
            events.append({
                "timestamp": str(event.get("EventTime", "")),
                "event_name": event.get("EventName", ""),
                "event_source": event.get("EventSource", ""),
                "username": event.get("Username", ""),
                "source_ip": cloud_event.get("sourceIPAddress", ""),
                "user_agent": cloud_event.get("userAgent", ""),
                "region": cloud_event.get("awsRegion", ""),
                "error_code": cloud_event.get("errorCode", ""),
                "error_message": cloud_event.get("errorMessage", ""),
                "resources": event.get("Resources", []),
            })

    return events


def identify_suspicious_activity(events: list[dict]) -> list[dict]:
    """识别表明入侵的可疑 CloudTrail 事件。"""
    suspicious_patterns = {
        "ConsoleLogin": "检测到控制台登录",
        "CreateAccessKey": "创建了新访问密钥",
        "CreateUser": "创建了新 IAM 用户",
        "AttachUserPolicy": "策略已附加到用户",
        "PutBucketPolicy": "S3 存储桶策略已修改",
        "AuthorizeSecurityGroupIngress": "安全组已开放",
        "RunInstances": "EC2 实例已启动",
        "CreateKeyPair": "SSH 密钥对已创建",
        "StopLogging": "CloudTrail 日志记录已停止",
        "DeleteTrail": "CloudTrail Trail 已删除",
        "ModifySnapshotAttribute": "快照已对外共享",
        "CreateLoginProfile": "为用户设置了控制台密码",
    }

    suspicious = []
    for event in events:
        event_name = event["event_name"]
        if event_name in suspicious_patterns:
            suspicious.append({
                **event,
                "reason": suspicious_patterns[event_name],
                "severity": "HIGH" if event_name in (
                    "StopLogging", "DeleteTrail", "CreateAccessKey", "AttachUserPolicy"
                ) else "MEDIUM",
            })

        if event.get("error_code") == "AccessDenied":
            suspicious.append({
                **event,
                "reason": "访问被拒绝 - 可能的侦察行为",
                "severity": "LOW",
            })

    return suspicious


def snapshot_ec2_instance(instance_id: str, region: str = "us-east-1") -> list[dict]:
    """对实例附加的所有 EBS 卷创建取证快照。"""
    ec2 = boto3.client("ec2", region_name=region)
    snapshots = []

    try:
        instance = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = instance["Reservations"]
        if not reservations:
            return [{"error": f"实例 {instance_id} 未找到"}]

        volumes = []
        for reservation in reservations:
            for inst in reservation["Instances"]:
                for mapping in inst.get("BlockDeviceMappings", []):
                    vol_id = mapping.get("Ebs", {}).get("VolumeId")
                    if vol_id:
                        volumes.append({"volume_id": vol_id, "device": mapping["DeviceName"]})

        for vol in volumes:
            snap = ec2.create_snapshot(
                VolumeId=vol["volume_id"],
                Description=f"Forensic snapshot - {instance_id} - {vol['device']} - "
                            f"{datetime.now(timezone.utc).strftime('%Y%m%d')}",
                TagSpecifications=[{
                    "ResourceType": "snapshot",
                    "Tags": [
                        {"Key": "Purpose", "Value": "forensics"},
                        {"Key": "SourceInstance", "Value": instance_id},
                        {"Key": "SourceVolume", "Value": vol["volume_id"]},
                    ],
                }],
            )
            snapshots.append({
                "snapshot_id": snap["SnapshotId"],
                "volume_id": vol["volume_id"],
                "device": vol["device"],
                "state": snap["State"],
            })

    except ClientError as e:
        snapshots.append({"error": str(e)})

    return snapshots


def collect_iam_activity(username: str) -> dict:
    """收集特定用户的 IAM 活动。"""
    iam = boto3.client("iam")
    result = {"user": username, "access_keys": [], "policies": [], "groups": []}

    try:
        keys = iam.list_access_keys(UserName=username)
        for key in keys.get("AccessKeyMetadata", []):
            last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
            result["access_keys"].append({
                "key_id": key["AccessKeyId"],
                "status": key["Status"],
                "created": str(key["CreateDate"]),
                "last_used": str(last_used.get("AccessKeyLastUsed", {}).get("LastUsedDate", "从未使用")),
                "last_service": last_used.get("AccessKeyLastUsed", {}).get("ServiceName", "N/A"),
            })

        policies = iam.list_attached_user_policies(UserName=username)
        result["policies"] = [p["PolicyArn"] for p in policies["AttachedPolicies"]]

        groups = iam.list_groups_for_user(UserName=username)
        result["groups"] = [g["GroupName"] for g in groups["Groups"]]

    except ClientError as e:
        result["error"] = str(e)

    return result


def generate_report(events: list, suspicious: list, snapshots: list, iam: dict) -> str:
    """生成云取证调查报告。"""
    lines = [
        "云取证调查报告",
        "=" * 50,
        f"日期：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        f"已收集 CloudTrail 事件：{len(events)}",
        f"可疑事件：{len(suspicious)}",
        f"已创建取证快照：{len(snapshots)}",
        "",
        "可疑活动：",
        "-" * 40,
    ]

    for s in suspicious[:15]:
        lines.append(f"  [{s['severity']}] {s['timestamp']} - {s['event_name']}")
        lines.append(f"    用户：{s['username']} | IP：{s['source_ip']} | {s['reason']}")

    if snapshots:
        lines.extend(["", "取证快照："])
        for snap in snapshots:
            if "error" not in snap:
                lines.append(f"  {snap['snapshot_id']}（卷：{snap['volume_id']}，设备：{snap['device']}）")

    if iam.get("access_keys"):
        lines.extend(["", f"IAM 活动（{iam['user']}）："])
        for key in iam["access_keys"]:
            lines.append(f"  密钥：{key['key_id']} | 状态：{key['status']} | 最后使用：{key['last_used']}")

    return "\n".join(lines)


if __name__ == "__main__":
    hours_back = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    instance_id = sys.argv[2] if len(sys.argv) > 2 else None
    username = sys.argv[3] if len(sys.argv) > 3 else None

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours_back)

    print(f"[*] 正在收集 CloudTrail 事件（{hours_back} 小时窗口）...")
    events = collect_cloudtrail_events(start_time, end_time)
    suspicious = identify_suspicious_activity(events)
    print(f"[*] 发现 {len(suspicious)} 个可疑事件")

    snapshots = []
    if instance_id:
        print(f"[*] 正在为 {instance_id} 创建取证快照...")
        snapshots = snapshot_ec2_instance(instance_id)

    iam_data = {}
    if username:
        print(f"[*] 正在收集 {username} 的 IAM 活动...")
        iam_data = collect_iam_activity(username)

    report = generate_report(events, suspicious, snapshots, iam_data)
    print(report)

    output = f"cloud_forensics_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
    with open(output, "w") as f:
        json.dump({"events": events, "suspicious": suspicious, "snapshots": snapshots, "iam": iam_data}, f, indent=2)
    print(f"\n[*] 结果已保存至 {output}")

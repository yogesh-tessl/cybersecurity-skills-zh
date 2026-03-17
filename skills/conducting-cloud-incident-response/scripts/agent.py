#!/usr/bin/env python3
"""云事件响应 Agent - 自动化 AWS/Azure 云 IR 遏制和证据采集。"""

import json
import logging
import argparse
import subprocess
from datetime import datetime, timedelta

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def aws_disable_access_key(username, access_key_id):
    """通过 AWS CLI 禁用受攻陷的 IAM 访问密钥。"""
    cmd = [
        "aws", "iam", "update-access-key",
        "--user-name", username,
        "--access-key-id", access_key_id,
        "--status", "Inactive",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        logger.info("已禁用用户 %s 的访问密钥 %s", username, access_key_id)
    else:
        logger.error("禁用密钥失败: %s", result.stderr)
    return result.returncode == 0


def aws_attach_deny_all(username):
    """为受攻陷的 IAM 用户附加 AWSDenyAll 策略。"""
    cmd = [
        "aws", "iam", "attach-user-policy",
        "--user-name", username,
        "--policy-arn", "arn:aws:iam::aws:policy/AWSDenyAll",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        logger.info("已为用户 %s 附加 AWSDenyAll 策略", username)
    return result.returncode == 0


def aws_isolate_ec2(instance_id, forensic_sg):
    """将 EC2 实例的安全组变更为取证隔离安全组以隔离实例。"""
    cmd = [
        "aws", "ec2", "modify-instance-attribute",
        "--instance-id", instance_id,
        "--groups", forensic_sg,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        logger.info("已使用安全组 %s 隔离 EC2 %s", forensic_sg, instance_id)
    return result.returncode == 0


def aws_snapshot_ebs(instance_id):
    """为 EC2 实例挂载的所有 EBS 卷创建快照。"""
    cmd = [
        "aws", "ec2", "describe-volumes",
        "--filters", f"Name=attachment.instance-id,Values={instance_id}",
        "--query", "Volumes[*].VolumeId",
        "--output", "text",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    volume_ids = result.stdout.strip().split()
    snapshots = []
    for vol_id in volume_ids:
        snap_cmd = [
            "aws", "ec2", "create-snapshot",
            "--volume-id", vol_id,
            "--description", f"IR 证据 - {instance_id} - {datetime.utcnow().isoformat()}",
        ]
        snap_result = subprocess.run(snap_cmd, capture_output=True, text=True)
        if snap_result.returncode == 0:
            snap_data = json.loads(snap_result.stdout)
            snapshots.append(snap_data.get("SnapshotId"))
            logger.info("已为卷 %s 创建快照 %s", vol_id, snap_data.get("SnapshotId"))
    return snapshots


def aws_query_cloudtrail(username, hours_back=24):
    """查询 CloudTrail 中特定 IAM 用户发起的 API 调用。"""
    start_time = (datetime.utcnow() - timedelta(hours=hours_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cmd = [
        "aws", "cloudtrail", "lookup-events",
        "--lookup-attributes", f"AttributeKey=Username,AttributeValue={username}",
        "--start-time", start_time,
        "--output", "json",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        events = json.loads(result.stdout).get("Events", [])
        logger.info("CloudTrail：过去 %d 小时内用户 %s 有 %d 个事件", hours_back, username, len(events))
        parsed = []
        for event in events:
            ct_event = json.loads(event.get("CloudTrailEvent", "{}"))
            parsed.append({
                "time": event.get("EventTime", ""),
                "event_name": event.get("EventName", ""),
                "source_ip": ct_event.get("sourceIPAddress", ""),
                "user_agent": ct_event.get("userAgent", ""),
                "resources": event.get("Resources", []),
            })
        return parsed
    return []


def aws_list_attacker_resources(username, events):
    """从 CloudTrail 事件中识别攻击者创建的资源。"""
    create_events = [
        e for e in events
        if e["event_name"].startswith(("Create", "Run", "Put", "Attach"))
    ]
    logger.info("识别到 %d 个资源创建事件", len(create_events))
    return create_events


def aws_check_all_regions_instances():
    """检查所有 AWS 区域的未授权 EC2 实例。"""
    cmd = ["aws", "ec2", "describe-regions", "--query", "Regions[*].RegionName", "--output", "text"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    regions = result.stdout.strip().split()
    all_instances = {}
    for region in regions:
        cmd = [
            "aws", "ec2", "describe-instances",
            "--region", region,
            "--query", "Reservations[*].Instances[*].[InstanceId,InstanceType,State.Name]",
            "--output", "json",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            instances = json.loads(r.stdout)
            running = [i for reservation in instances for i in reservation if i[2] == "running"]
            if running:
                all_instances[region] = running
    logger.info("在 %d 个区域中发现实例", len(all_instances))
    return all_instances


def generate_ir_report(incident_id, username, events, snapshots, containment_actions):
    """生成云事件响应报告。"""
    report = {
        "incident_id": incident_id,
        "timestamp": datetime.utcnow().isoformat(),
        "compromised_identity": username,
        "cloudtrail_events": len(events),
        "evidence_snapshots": snapshots,
        "containment_actions": containment_actions,
        "attacker_activity": events[:20],
    }
    print(json.dumps(report, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description="云事件响应 Agent")
    parser.add_argument("--incident-id", required=True, help="事件 ID")
    parser.add_argument("--username", required=True, help="受攻陷的 IAM 用户名")
    parser.add_argument("--access-key-id", help="要禁用的受攻陷访问密钥")
    parser.add_argument("--instance-id", help="要隔离的 EC2 实例")
    parser.add_argument("--forensic-sg", default="sg-forensic-isolate", help="取证安全组 ID")
    parser.add_argument("--output", default="cloud_ir_report.json")
    args = parser.parse_args()

    containment = []

    if args.access_key_id:
        aws_disable_access_key(args.username, args.access_key_id)
        containment.append(f"已禁用访问密钥 {args.access_key_id}")

    aws_attach_deny_all(args.username)
    containment.append(f"已为 {args.username} 附加 AWSDenyAll 策略")

    snapshots = []
    if args.instance_id:
        aws_isolate_ec2(args.instance_id, args.forensic_sg)
        containment.append(f"已隔离 EC2 {args.instance_id}")
        snapshots = aws_snapshot_ebs(args.instance_id)

    events = aws_query_cloudtrail(args.username, hours_back=72)
    attacker_actions = aws_list_attacker_resources(args.username, events)

    report = generate_ir_report(args.incident_id, args.username, events, snapshots, containment)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("IR 报告已保存到 %s", args.output)


if __name__ == "__main__":
    main()

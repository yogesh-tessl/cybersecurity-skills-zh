#!/usr/bin/env python3
"""用于安全监控和威胁检测的 CloudTrail 日志分析 Agent。"""

import json
import sys
import argparse
from datetime import datetime, timedelta
from collections import Counter

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("请安装 boto3: pip install boto3")
    sys.exit(1)


SUSPICIOUS_EVENTS = {
    "ConsoleLogin": "潜在的未授权控制台访问",
    "StopLogging": "CloudTrail 日志已禁用——掩盖痕迹",
    "DeleteTrail": "CloudTrail 跟踪已删除——销毁证据",
    "CreateUser": "创建了新 IAM 用户——可能是持久化",
    "CreateAccessKey": "创建了新访问密钥——潜在的凭据窃取",
    "AttachUserPolicy": "策略附加到用户——权限提升",
    "PutBucketPolicy": "S3 存储桶策略已更改——数据暴露风险",
    "AuthorizeSecurityGroupIngress": "安全组已开放——横向移动",
    "RunInstances": "已启动 EC2 实例——挖矿或 C2",
    "CreateRole": "创建了新 IAM 角色——权限提升",
    "AssumeRole": "已代入角色——潜在的横向移动",
    "PutUserPolicy": "已为用户添加内联策略",
    "DeleteBucketEncryption": "存储桶加密已移除",
    "DisableKey": "KMS 密钥已禁用——勒索软件指标",
    "ModifyInstanceAttribute": "实例属性已更改",
}


def get_cloudtrail_client(region="us-east-1"):
    """创建 CloudTrail 客户端。"""
    return boto3.client("cloudtrail", region_name=region)


def lookup_events(client, event_name=None, hours=24, max_results=50):
    """查找 CloudTrail 事件，可选过滤。"""
    start_time = datetime.utcnow() - timedelta(hours=hours)
    kwargs = {"StartTime": start_time, "MaxResults": max_results,
              "LookupAttributes": []}
    if event_name:
        kwargs["LookupAttributes"] = [{"AttributeKey": "EventName", "AttributeValue": event_name}]
    try:
        resp = client.lookup_events(**kwargs)
        events = []
        for e in resp.get("Events", []):
            detail = json.loads(e.get("CloudTrailEvent", "{}"))
            events.append({
                "event_name": e.get("EventName"),
                "event_time": str(e.get("EventTime")),
                "username": e.get("Username", "未知"),
                "source_ip": detail.get("sourceIPAddress", "未知"),
                "user_agent": detail.get("userAgent", "未知"),
                "region": detail.get("awsRegion", "未知"),
                "error_code": detail.get("errorCode"),
                "error_message": detail.get("errorMessage"),
                "resources": [r.get("ResourceName", "") for r in e.get("Resources", [])],
            })
        return events
    except ClientError as e:
        return [{"error": str(e)}]


def detect_suspicious_activity(client, hours=24):
    """扫描 CloudTrail 中的可疑 API 调用。"""
    detections = []
    for event_name, description in SUSPICIOUS_EVENTS.items():
        events = lookup_events(client, event_name=event_name, hours=hours)
        for e in events:
            if e.get("error"):
                continue
            severity = "CRITICAL" if event_name in ["StopLogging", "DeleteTrail", "DisableKey"] \
                else "HIGH" if event_name in ["CreateUser", "CreateAccessKey", "AttachUserPolicy"] \
                else "MEDIUM"
            detections.append({
                "event": event_name, "description": description,
                "severity": severity, "user": e["username"],
                "source_ip": e["source_ip"], "time": e["event_time"],
                "resources": e["resources"],
            })
    return sorted(detections, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(x["severity"], 3))


def detect_failed_auth(client, hours=24):
    """检测失败的身份验证尝试。"""
    events = lookup_events(client, event_name="ConsoleLogin", hours=hours, max_results=100)
    failed = [e for e in events if e.get("error_code")]
    by_ip = Counter(e["source_ip"] for e in failed)
    by_user = Counter(e["username"] for e in failed)
    return {"total_failed": len(failed), "by_source_ip": dict(by_ip.most_common(10)),
            "by_username": dict(by_user.most_common(10))}


def detect_unauthorized_regions(client, authorized_regions, hours=24):
    """检测来自未授权 AWS 区域的 API 调用。"""
    events = lookup_events(client, hours=hours, max_results=100)
    unauthorized = [e for e in events if e.get("region") and
                    e["region"] not in authorized_regions and not e.get("error")]
    return unauthorized


def analyze_user_activity(client, username, hours=24):
    """分析特定用户的所有活动。"""
    kwargs = {"StartTime": datetime.utcnow() - timedelta(hours=hours),
              "MaxResults": 50,
              "LookupAttributes": [{"AttributeKey": "Username", "AttributeValue": username}]}
    try:
        resp = client.lookup_events(**kwargs)
        actions = Counter()
        timeline = []
        for e in resp.get("Events", []):
            actions[e.get("EventName")] += 1
            timeline.append({"event": e.get("EventName"), "time": str(e.get("EventTime"))})
        return {"user": username, "total_events": len(timeline),
                "actions": dict(actions.most_common(20)), "timeline": timeline[:20]}
    except ClientError as e:
        return {"error": str(e)}


def run_cloudtrail_analysis(region="us-east-1", hours=24):
    """运行全面的 CloudTrail 安全分析。"""
    client = get_cloudtrail_client(region)

    print(f"\n{'='*60}")
    print(f"  CLOUDTRAIL 安全分析")
    print(f"  区域: {region} | 回溯: {hours} 小时")
    print(f"  生成时间: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    detections = detect_suspicious_activity(client, hours)
    print(f"--- 可疑活动（{len(detections)} 个检测）---")
    for d in detections[:15]:
        print(f"  [{d['severity']}] {d['event']}: {d['description']}")
        print(f"    用户: {d['user']} | IP: {d['source_ip']} | 时间: {d['time']}")

    auth = detect_failed_auth(client, hours)
    print(f"\n--- 失败的身份验证 ---")
    print(f"  失败总次数: {auth['total_failed']}")
    print(f"  Top IP: {auth['by_source_ip']}")
    print(f"  Top 用户: {auth['by_username']}")

    print(f"\n{'='*60}\n")
    return {"detections": detections, "auth_failures": auth}


def main():
    parser = argparse.ArgumentParser(description="CloudTrail 日志分析 Agent")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--hours", type=int, default=24, help="回溯小时数")
    parser.add_argument("--analyze", action="store_true", help="运行完整分析")
    parser.add_argument("--user", help="分析特定用户活动")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.user:
        client = get_cloudtrail_client(args.region)
        result = analyze_user_activity(client, args.user, args.hours)
        print(json.dumps(result, indent=2, default=str))
    elif args.analyze:
        report = run_cloudtrail_analysis(args.region, args.hours)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
            print(f"[+] 报告已保存至 {args.output}")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

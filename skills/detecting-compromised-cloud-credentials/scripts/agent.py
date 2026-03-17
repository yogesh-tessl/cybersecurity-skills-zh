#!/usr/bin/env python3
"""使用 AWS CloudTrail 和 GuardDuty 检测被入侵的云凭据的 Agent。"""

import json
import subprocess
import sys
from datetime import datetime, timedelta


def aws_cli(args):
    """执行 AWS CLI 命令并返回 JSON 输出。"""
    cmd = ["aws"] + args + ["--output", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0 and result.stdout.strip():
            return json.loads(result.stdout)
        return {"error": result.stderr.strip()} if result.returncode != 0 else {}
    except Exception as e:
        return {"error": str(e)}


def get_guardduty_credential_findings():
    """获取与凭据入侵相关的 GuardDuty 发现。"""
    det_result = aws_cli(["guardduty", "list-detectors"])
    detector_id = det_result.get("DetectorIds", [None])[0]
    if not detector_id:
        return {"error": "未找到 GuardDuty 检测器"}

    credential_types = [
        "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
        "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS",
        "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B",
        "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom",
        "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
        "Recon:IAMUser/MaliciousIPCaller.Custom",
        "Discovery:IAMUser/AnomalousBehavior",
        "InitialAccess:IAMUser/AnomalousBehavior",
        "Persistence:IAMUser/AnomalousBehavior",
    ]
    criteria = {"Criterion": {"type": {"Eq": credential_types}, "service.archived": {"Eq": ["false"]}}}
    findings_result = aws_cli([
        "guardduty", "list-findings",
        "--detector-id", detector_id,
        "--finding-criteria", json.dumps(criteria),
    ])
    finding_ids = findings_result.get("FindingIds", [])
    if not finding_ids:
        return {"findings": [], "count": 0}

    details = aws_cli(["guardduty", "get-findings", "--detector-id", detector_id, "--finding-ids"] + finding_ids[:25])
    parsed = []
    for f in details.get("Findings", []):
        parsed.append({
            "type": f.get("Type"),
            "severity": f.get("Severity"),
            "title": f.get("Title"),
            "account": f.get("AccountId"),
            "region": f.get("Region"),
            "resource": f.get("Resource", {}).get("AccessKeyDetails", {}),
            "action": f.get("Service", {}).get("Action", {}),
        })
    return {"count": len(parsed), "findings": parsed}


def query_cloudtrail_for_key(access_key_id, hours=24):
    """查询特定访问密钥的所有 CloudTrail API 调用记录。"""
    end_time = datetime.utcnow()
    start_time = end_time - timedelta(hours=hours)
    result = aws_cli([
        "cloudtrail", "lookup-events",
        "--lookup-attributes", json.dumps([{"AttributeKey": "AccessKeyId", "AttributeValue": access_key_id}]),
        "--start-time", start_time.isoformat() + "Z",
        "--end-time", end_time.isoformat() + "Z",
        "--max-results", "50",
    ])
    events = []
    for e in result.get("Events", []):
        detail = json.loads(e.get("CloudTrailEvent", "{}"))
        events.append({
            "time": e.get("EventTime"),
            "event_name": e.get("EventName"),
            "source_ip": detail.get("sourceIPAddress"),
            "user_agent": detail.get("userAgent", "")[:100],
            "region": detail.get("awsRegion"),
            "resources": e.get("Resources", []),
        })
    return {"access_key": access_key_id, "events": events, "total": len(events)}


def detect_anomalous_api_calls(access_key_id, hours=24):
    """检测可能被入侵的密钥的异常 API 调用模式。"""
    trail = query_cloudtrail_for_key(access_key_id, hours)
    events = trail.get("events", [])

    regions = set()
    ips = set()
    api_calls = {}
    recon_apis = ["ListBuckets", "DescribeInstances", "ListUsers", "GetCallerIdentity",
                  "ListRoles", "ListAccessKeys", "DescribeRegions", "ListFunctions"]
    recon_count = 0

    for e in events:
        if e.get("region"):
            regions.add(e["region"])
        if e.get("source_ip"):
            ips.add(e["source_ip"])
        name = e.get("event_name", "")
        api_calls[name] = api_calls.get(name, 0) + 1
        if name in recon_apis:
            recon_count += 1

    anomaly_score = 0
    indicators = []
    if len(regions) > 3:
        anomaly_score += 30
        indicators.append(f"多区域活动: {len(regions)} 个区域")
    if len(ips) > 3:
        anomaly_score += 25
        indicators.append(f"多个来源 IP: {len(ips)} 个")
    if recon_count > 5:
        anomaly_score += 25
        indicators.append(f"侦察类 API: {recon_count} 次调用")
    if any(api in api_calls for api in ["CreateUser", "CreateAccessKey", "AttachUserPolicy"]):
        anomaly_score += 40
        indicators.append("检测到持久化 API 调用")

    return {
        "access_key": access_key_id,
        "anomaly_score": min(100, anomaly_score),
        "indicators": indicators,
        "unique_regions": list(regions),
        "unique_ips": list(ips),
        "top_apis": sorted(api_calls.items(), key=lambda x: x[1], reverse=True)[:15],
    }


def revoke_iam_sessions(username):
    """通过添加内联拒绝策略撤销 IAM 用户的所有活跃会话。"""
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "DateLessThan": {"aws:TokenIssueTime": datetime.utcnow().isoformat() + "Z"}
            },
        }],
    })
    return aws_cli([
        "iam", "put-user-policy",
        "--user-name", username,
        "--policy-name", "RevokeOldSessions",
        "--policy-document", policy,
    ])


def deactivate_access_key(access_key_id, username):
    """停用被入侵的访问密钥。"""
    return aws_cli([
        "iam", "update-access-key",
        "--access-key-id", access_key_id,
        "--user-name", username,
        "--status", "Inactive",
    ])


def generate_report():
    """生成凭据入侵检测报告。"""
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "guardduty_findings": get_guardduty_credential_findings(),
    }


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "report"
    if action == "report":
        print(json.dumps(generate_report(), indent=2, default=str))
    elif action == "findings":
        print(json.dumps(get_guardduty_credential_findings(), indent=2, default=str))
    elif action == "trail" and len(sys.argv) > 2:
        hours = int(sys.argv[3]) if len(sys.argv) > 3 else 24
        print(json.dumps(query_cloudtrail_for_key(sys.argv[2], hours), indent=2, default=str))
    elif action == "analyze" and len(sys.argv) > 2:
        print(json.dumps(detect_anomalous_api_calls(sys.argv[2]), indent=2, default=str))
    elif action == "deactivate" and len(sys.argv) > 3:
        print(json.dumps(deactivate_access_key(sys.argv[2], sys.argv[3]), indent=2))
    elif action == "revoke" and len(sys.argv) > 2:
        print(json.dumps(revoke_iam_sessions(sys.argv[2]), indent=2))
    else:
        print("用法: agent.py [report|findings|trail <密钥ID> [小时数]|analyze <密钥ID>|deactivate <密钥ID> <用户>|revoke <用户>]")

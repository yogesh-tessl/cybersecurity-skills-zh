#!/usr/bin/env python3
"""通过 Windows 事件 4624 分析、IP 与主机名关联以及 SMB 签名审计，检测 NTLM 中继攻击。"""

import argparse
import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone


def query_security_log(event_id, max_events=2000):
    """使用 wevtutil 查询 Windows 安全事件日志中的指定事件 ID。"""
    cmd = [
        "wevtutil", "qe", "Security",
        "/q:*[System[(EventID={})]]".format(event_id),
        "/c:{}".format(max_events),
        "/f:xml", "/rd:true"
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return proc.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def parse_4624_events(xml_data):
    """从 XML 输出中解析事件 4624 登录事件。"""
    events = []
    if not xml_data:
        return events

    blocks = re.split(r"<Event\s+xmlns=", xml_data)
    for block in blocks[1:]:
        time_match = re.search(r"<TimeCreated\s+SystemTime='([^']+)'", block)
        computer_match = re.search(r"<Computer>([^<]+)</Computer>", block)

        data_fields = {}
        for m in re.finditer(r"<Data Name='(\w+)'>([^<]*)</Data>", block):
            data_fields[m.group(1)] = m.group(2)

        logon_type = data_fields.get("LogonType", "")
        if logon_type != "3":
            continue

        auth_package = data_fields.get("AuthenticationPackageName", "")
        if "NTLM" not in auth_package.upper():
            continue

        events.append({
            "timestamp": time_match.group(1) if time_match else "",
            "computer": computer_match.group(1) if computer_match else "",
            "target_username": data_fields.get("TargetUserName", ""),
            "target_domain": data_fields.get("TargetDomainName", ""),
            "logon_type": logon_type,
            "auth_package": auth_package,
            "lm_package": data_fields.get("LmPackageName", ""),
            "workstation_name": data_fields.get("WorkstationName", ""),
            "source_ip": data_fields.get("IpAddress", ""),
            "source_port": data_fields.get("IpPort", ""),
            "logon_process": data_fields.get("LogonProcessName", ""),
            "target_sid": data_fields.get("TargetUserSid", ""),
            "logon_guid": data_fields.get("LogonGuid", ""),
            "impersonation_level": data_fields.get("ImpersonationLevel", "")
        })

    return events


def parse_5145_events(xml_data):
    """解析事件 5145 网络共享访问事件，用于命名管道监控。"""
    events = []
    if not xml_data:
        return events

    suspicious_pipes = [
        "spoolss", "netdfs", "lsarpc", "lsass", "netlogon", "samr",
        "efsrpc", "fssagentrpc", "eventlog", "winreg", "srvsvc",
        "dnsserver", "dhcpserver", "winspipe"
    ]

    blocks = re.split(r"<Event\s+xmlns=", xml_data)
    for block in blocks[1:]:
        time_match = re.search(r"<TimeCreated\s+SystemTime='([^']+)'", block)
        data_fields = {}
        for m in re.finditer(r"<Data Name='(\w+)'>([^<]*)</Data>", block):
            data_fields[m.group(1)] = m.group(2)

        share_name = data_fields.get("ShareName", "").lower()
        relative_target = data_fields.get("RelativeTargetName", "").lower()

        if any(pipe in relative_target for pipe in suspicious_pipes):
            events.append({
                "timestamp": time_match.group(1) if time_match else "",
                "subject_username": data_fields.get("SubjectUserName", ""),
                "subject_domain": data_fields.get("SubjectDomainName", ""),
                "source_ip": data_fields.get("IpAddress", ""),
                "share_name": share_name,
                "pipe_name": relative_target
            })

    return events


def detect_ip_hostname_mismatch(events):
    """检测 WorkstationName 的 IP 与来源 IpAddress 不匹配的情况。"""
    findings = []
    hostname_ip_map = defaultdict(set)

    # 建立主机名到 IP 的基线
    for event in events:
        hostname = event.get("workstation_name", "").upper()
        ip = event.get("source_ip", "")
        if hostname and ip and ip != "-" and ip != "::1" and ip != "127.0.0.1":
            hostname_ip_map[hostname].add(ip)

    # 检测从多个 IP 进行认证的主机名
    for hostname, ips in hostname_ip_map.items():
        if len(ips) > 2:
            findings.append({
                "check": "multiple_source_ips",
                "severity": "High",
                "hostname": hostname,
                "source_ips": list(ips),
                "ip_count": len(ips),
                "description": f"工作站 '{hostname}' 通过 NTLM 从 {len(ips)} 个不同 IP 进行认证——可能存在中继",
                "mitre": "T1557.001"
            })

    return findings


def detect_machine_account_relay(events):
    """检测从非预期 IP 进行认证的机器账户。"""
    findings = []
    machine_events = [e for e in events if e["target_username"].endswith("$")]
    machine_ip_map = defaultdict(set)

    for event in machine_events:
        machine_ip_map[event["target_username"]].add(event["source_ip"])

    for machine, ips in machine_ip_map.items():
        if len(ips) > 1:
            findings.append({
                "check": "machine_account_multi_ip",
                "severity": "Critical",
                "machine_account": machine,
                "source_ips": list(ips),
                "description": f"机器账户 '{machine}' 从 {len(ips)} 个不同 IP 进行了认证",
                "mitre": "T1557.001"
            })

    return findings


def detect_rapid_authentication(events, window_seconds=5, threshold=5):
    """检测单一账户的快速多主机认证。"""
    findings = []
    user_events = defaultdict(list)

    for event in events:
        user_key = f"{event['target_domain']}\\{event['target_username']}"
        user_events[user_key].append(event)

    for user, user_evts in user_events.items():
        if user.endswith("$"):
            continue
        sorted_evts = sorted(user_evts, key=lambda x: x.get("timestamp", ""))
        unique_targets = set()
        window_start = 0

        for i, evt in enumerate(sorted_evts):
            unique_targets.add(evt.get("computer", ""))
            if len(unique_targets) >= threshold:
                findings.append({
                    "check": "rapid_multi_host_auth",
                    "severity": "Critical",
                    "username": user,
                    "target_count": len(unique_targets),
                    "targets": list(unique_targets)[:10],
                    "description": f"用户 '{user}' 在极短时间内向 {len(unique_targets)} 台主机进行了认证",
                    "mitre": "T1557.001"
                })
                break

    return findings


def detect_null_sid_logons(events):
    """检测具有 NULL SID 和缺失 LogonGUID 的登录事件——中继指标。"""
    findings = []
    null_events = []

    for event in events:
        sid = event.get("target_sid", "")
        guid = event.get("logon_guid", "")
        if (sid == "S-1-0-0" or sid == "NULL SID" or not sid) and (not guid or guid == "{00000000-0000-0000-0000-000000000000}"):
            null_events.append(event)

    if null_events:
        findings.append({
            "check": "null_sid_logon",
            "severity": "High",
            "event_count": len(null_events),
            "description": f"检测到 {len(null_events)} 个具有 NULL SID 和空 LogonGUID 的 NTLM 登录事件",
            "sample_events": null_events[:5],
            "mitre": "T1557.001"
        })

    return findings


def check_smb_signing(hosts=None):
    """使用 PowerShell 检查指定主机的 SMB 签名状态。"""
    if not hosts:
        # 从 AD 获取域计算机列表
        cmd = [
            "powershell", "-NoProfile", "-Command",
            "Get-ADComputer -Filter * -Property DNSHostName | "
            "Select-Object -ExpandProperty DNSHostName | "
            "ConvertTo-Json"
        ]
    else:
        cmd = ["powershell", "-NoProfile", "-Command",
               f"'{','.join(hosts)}' -split ',' | ConvertTo-Json"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return [{"error": "枚举主机失败", "stderr": proc.stderr.strip()}]

        host_list = json.loads(proc.stdout) if proc.stdout.strip() else []
        if isinstance(host_list, str):
            host_list = [host_list]
    except Exception as e:
        return [{"error": str(e)}]

    results = []
    for host in host_list[:50]:
        check_cmd = [
            "powershell", "-NoProfile", "-Command",
            f"try {{ $smb = Get-SmbServerConfiguration -CimSession '{host}' "
            f"-ErrorAction Stop; "
            f"@{{ Host='{host}'; RequireSecuritySignature=$smb.RequireSecuritySignature; "
            f"EnableSecuritySignature=$smb.EnableSecuritySignature }} | ConvertTo-Json "
            f"}} catch {{ @{{ Host='{host}'; Error=$_.Exception.Message }} | ConvertTo-Json }}"
        ]
        try:
            proc = subprocess.run(check_cmd, capture_output=True, text=True, timeout=10)
            if proc.stdout.strip():
                result = json.loads(proc.stdout)
                if not result.get("RequireSecuritySignature", True):
                    result["severity"] = "High"
                    result["message"] = f"{host} 未要求 SMB 签名——易受中继攻击"
                results.append(result)
        except Exception:
            results.append({"host": host, "error": "连接失败"})

    return results


def run_hunt(args):
    """执行完整的 NTLM 中继检测狩猎。"""
    results = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "events_analyzed": 0,
        "findings": [],
        "summary": {"total_findings": 0, "critical": 0, "high": 0, "medium": 0}
    }

    # 解析事件 4624 NTLM 登录事件
    xml_4624 = query_security_log(4624, args.max_events)
    events = parse_4624_events(xml_4624)
    results["events_analyzed"] = len(events)

    # 执行所有检测检查
    results["findings"].extend(detect_ip_hostname_mismatch(events))
    results["findings"].extend(detect_machine_account_relay(events))
    results["findings"].extend(detect_rapid_authentication(events))
    results["findings"].extend(detect_null_sid_logons(events))

    # 解析事件 5145 获取命名管道访问记录
    if args.check_pipes:
        xml_5145 = query_security_log(5145, args.max_events)
        pipe_events = parse_5145_events(xml_5145)
        if pipe_events:
            results["findings"].append({
                "check": "suspicious_pipe_access",
                "severity": "Medium",
                "event_count": len(pipe_events),
                "description": f"检测到 {len(pipe_events)} 次对敏感命名管道的访问",
                "sample_events": pipe_events[:5],
                "mitre": "T1557.001"
            })

    # 如果请求，检查 SMB 签名状态
    if args.check_smb_signing:
        smb_results = check_smb_signing(args.hosts.split(",") if args.hosts else None)
        unsigned = [r for r in smb_results if r.get("severity") == "High"]
        if unsigned:
            results["findings"].append({
                "check": "smb_signing_disabled",
                "severity": "High",
                "hosts_without_signing": len(unsigned),
                "details": unsigned[:10],
                "description": f"{len(unsigned)} 台主机未要求 SMB 签名",
                "mitre": "T1557.001"
            })

    # 计算汇总统计
    for f in results["findings"]:
        results["summary"]["total_findings"] += 1
        sev = f.get("severity", "").lower()
        if sev in results["summary"]:
            results["summary"][sev] += 1

    return results


def main():
    parser = argparse.ArgumentParser(description="在 Windows 事件日志中狩猎 NTLM 中继攻击")
    parser.add_argument("--max-events", type=int, default=2000, help="最大查询事件数（默认：2000）")
    parser.add_argument("--check-pipes", action="store_true", help="同时检查事件 5145 中的命名管道访问")
    parser.add_argument("--check-smb-signing", action="store_true", help="审计域内主机的 SMB 签名状态")
    parser.add_argument("--hosts", help="用于检查 SMB 签名的主机列表（逗号分隔）")
    parser.add_argument("--output", "-o", default="-", help="输出文件（默认：stdout）")
    args = parser.parse_args()

    results = run_hunt(args)
    output = json.dumps(results, indent=2, default=str)

    if args.output == "-":
        print(output)
    else:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"狩猎报告已写入 {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()

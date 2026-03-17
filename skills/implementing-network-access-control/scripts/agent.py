#!/usr/bin/env python3
"""网络访问控制（802.1X/NAC）监控 Agent，使用 RADIUS 和 SNMP。"""

import json
import sys
import argparse
import socket
import struct
from datetime import datetime
from collections import Counter

try:
    from pyrad.client import Client
    from pyrad.dictionary import Dictionary
    from pyrad import packet
except ImportError:
    print("请安装 pyrad：pip install pyrad")
    sys.exit(1)

try:
    from pysnmp.hlapi import (getCmd, nextCmd, SnmpEngine, CommunityData,
                               UdpTransportTarget, ContextData, ObjectType, ObjectIdentity)
    HAS_SNMP = True
except ImportError:
    HAS_SNMP = False


def test_radius_auth(server, secret, username, password, port=1812):
    """测试用户凭据对的 RADIUS 认证。"""
    srv = Client(server=server, secret=secret.encode(),
                 dict=Dictionary(dict_file=None))
    srv.AuthPort = port
    req = srv.CreateAuthPacket(code=packet.AccessRequest, User_Name=username)
    req["User-Password"] = req.PwCrypt(password)
    req["NAS-IP-Address"] = "192.168.1.1"
    req["NAS-Port-Type"] = "Ethernet"
    req["NAS-Port"] = 1
    try:
        reply = srv.SendPacket(req)
        if reply.code == packet.AccessAccept:
            attrs = {}
            for key in reply.keys():
                attrs[key] = reply[key]
            return {"status": "ACCEPT", "user": username, "attributes": str(attrs)}
        elif reply.code == packet.AccessReject:
            return {"status": "REJECT", "user": username, "reason": "凭据无效"}
        elif reply.code == packet.AccessChallenge:
            return {"status": "CHALLENGE", "user": username, "reason": "需要额外认证"}
    except Exception as e:
        return {"status": "ERROR", "user": username, "error": str(e)}


def parse_radius_log(log_file, max_lines=1000):
    """解析 FreeRADIUS 日志文件中的认证事件。"""
    events = []
    try:
        with open(log_file, "r") as f:
            for i, line in enumerate(f):
                if i >= max_lines:
                    break
                if "Auth:" in line or "Login" in line:
                    parts = line.strip().split()
                    event = {"raw": line.strip(), "timestamp": " ".join(parts[:3]) if len(parts) > 3 else ""}
                    if "Login OK" in line:
                        event["result"] = "SUCCESS"
                    elif "Login incorrect" in line:
                        event["result"] = "FAILURE"
                    elif "Invalid user" in line:
                        event["result"] = "INVALID_USER"
                    else:
                        event["result"] = "OTHER"
                    events.append(event)
    except FileNotFoundError:
        events.append({"error": f"日志文件未找到：{log_file}"})
    return events


def check_switch_port_status(switch_ip, community="public"):
    """通过 SNMP 查询交换机的 802.1X 端口认证状态。"""
    if not HAS_SNMP:
        return [{"error": "未安装 pysnmp。请运行：pip install pysnmp"}]

    dot1x_auth_oid = "1.3.6.1.2.1.8802.1.1.1.1.2.1.1.1"
    results = []
    iterator = nextCmd(
        SnmpEngine(), CommunityData(community),
        UdpTransportTarget((switch_ip, 161)),
        ContextData(),
        ObjectType(ObjectIdentity(dot1x_auth_oid)),
        maxRows=100)

    for errorIndication, errorStatus, errorIndex, varBinds in iterator:
        if errorIndication or errorStatus:
            results.append({"error": str(errorIndication or errorStatus)})
            break
        for varBind in varBinds:
            oid, value = varBind
            port_index = str(oid).split(".")[-1]
            auth_states = {1: "initialize", 2: "disconnected", 3: "connecting",
                           4: "authenticating", 5: "authenticated",
                           6: "aborting", 7: "held", 8: "forceAuth", 9: "forceUnauth"}
            results.append({
                "port": port_index,
                "state": auth_states.get(int(value), f"unknown({value})"),
                "state_code": int(value)
            })
    return results


def analyze_auth_events(events):
    """分析认证事件中的安全问题。"""
    result_counts = Counter(e.get("result", "UNKNOWN") for e in events)
    total = len(events)
    failures = result_counts.get("FAILURE", 0) + result_counts.get("INVALID_USER", 0)
    success_rate = round((result_counts.get("SUCCESS", 0) / max(total, 1)) * 100, 1)

    analysis = {
        "total_events": total,
        "successes": result_counts.get("SUCCESS", 0),
        "failures": failures,
        "invalid_users": result_counts.get("INVALID_USER", 0),
        "success_rate": success_rate,
        "risk_level": "HIGH" if failures > total * 0.3 else "MEDIUM" if failures > total * 0.1 else "LOW",
    }

    if failures > 20:
        analysis["alert"] = "认证失败次数过多 - 可能存在暴力破解攻击"

    return analysis


def generate_nac_policy_check():
    """生成 NAC 合规策略检查清单。"""
    policies = [
        {"check": "802.1X 执行", "requirement": "所有接入端口配置 dot1x",
         "standard": "PCI-DSS 1.2"},
        {"check": "访客 VLAN 隔离", "requirement": "未认证设备在受限 VLAN 上",
         "standard": "NIST 800-53 AC-4"},
        {"check": "MAB 回退", "requirement": "为非认证客户端设备提供 MAC 认证旁路",
         "standard": "最佳实践"},
        {"check": "EAP-TLS 证书", "requirement": "托管设备使用基于证书的认证",
         "standard": "NIST 800-53 IA-5"},
        {"check": "态势评估", "requirement": "完整访问前进行端点合规检查",
         "standard": "PCI-DSS 5.3"},
        {"check": "动态 VLAN 分配", "requirement": "通过 RADIUS 属性进行基于角色的 VLAN",
         "standard": "NIST 800-53 AC-6"},
        {"check": "重新认证定时器", "requirement": "每 3600 秒定期重新认证",
         "standard": "最佳实践"},
        {"check": "RADIUS 计费", "requirement": "启用计费以提供审计追踪",
         "standard": "SOC 2 CC6.1"},
    ]
    return policies


def run_nac_audit(radius_log=None, switch_ip=None, community="public"):
    """运行 NAC 安全审计。"""
    print(f"\n{'='*60}")
    print(f"  网络访问控制审计")
    print(f"  生成时间：{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"{'='*60}\n")

    policies = generate_nac_policy_check()
    print(f"--- NAC 策略检查清单 ---")
    for p in policies:
        print(f"  [ ] {p['check']}：{p['requirement']} ({p['standard']})")

    if radius_log:
        events = parse_radius_log(radius_log)
        analysis = analyze_auth_events(events)
        print(f"\n--- RADIUS 认证分析 ---")
        print(f"  事件总数：  {analysis['total_events']}")
        print(f"  成功次数：  {analysis['successes']}")
        print(f"  失败次数：  {analysis['failures']}")
        print(f"  成功率：    {analysis['success_rate']}%")
        print(f"  风险级别：  {analysis['risk_level']}")
        if analysis.get("alert"):
            print(f"  告警：{analysis['alert']}")

    if switch_ip:
        ports = check_switch_port_status(switch_ip, community)
        print(f"\n--- 交换机端口状态（{switch_ip}）---")
        for p in ports[:20]:
            if "error" in p:
                print(f"  错误：{p['error']}")
            else:
                icon = "[OK]" if p["state"] == "authenticated" else "[!!]"
                print(f"  {icon} 端口 {p['port']}：{p['state']}")

    print(f"\n{'='*60}\n")
    return {"policies": policies}


def main():
    parser = argparse.ArgumentParser(description="网络访问控制 Agent")
    parser.add_argument("--audit", action="store_true", help="运行 NAC 审计")
    parser.add_argument("--radius-log", help="FreeRADIUS 日志文件路径")
    parser.add_argument("--switch", help="用于 SNMP 802.1X 状态检查的交换机 IP")
    parser.add_argument("--community", default="public", help="SNMP 团体字符串")
    parser.add_argument("--test-auth", nargs=4, metavar=("SERVER", "SECRET", "USER", "PASS"),
                        help="测试 RADIUS 认证")
    parser.add_argument("--output", help="将报告保存为 JSON")
    args = parser.parse_args()

    if args.test_auth:
        result = test_radius_auth(*args.test_auth)
        print(json.dumps(result, indent=2))
    elif args.audit:
        report = run_nac_audit(args.radius_log, args.switch, args.community)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2, default=str)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

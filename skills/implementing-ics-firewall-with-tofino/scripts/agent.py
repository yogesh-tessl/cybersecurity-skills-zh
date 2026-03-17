#!/usr/bin/env python3
"""审计和配置Tofino ICS防火墙规则的代理。"""

import json
import argparse
import re
from datetime import datetime
from collections import Counter, defaultdict


OT_PROTOCOLS = {
    "modbus": {"port": 502, "layer": "TCP", "dpi": True},
    "enip": {"port": 44818, "layer": "TCP/UDP", "dpi": True},
    "dnp3": {"port": 20000, "layer": "TCP", "dpi": True},
    "opc_ua": {"port": 4840, "layer": "TCP", "dpi": True},
    "s7comm": {"port": 102, "layer": "TCP", "dpi": True},
    "bacnet": {"port": 47808, "layer": "UDP", "dpi": True},
    "iec61850_mms": {"port": 102, "layer": "TCP", "dpi": True},
    "profinet": {"port": 34964, "layer": "UDP", "dpi": False},
}

RISKY_MODBUS_FUNCTIONS = {
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
}


def audit_firewall_rules(rules_path):
    """审计Tofino防火墙规则中的安全问题。"""
    with open(rules_path) as f:
        rules = json.load(f)
    rule_list = rules if isinstance(rules, list) else rules.get("rules", [])
    findings = []

    for rule in rule_list:
        action = rule.get("action", "").lower()
        src = rule.get("source", rule.get("src", "any"))
        dst = rule.get("destination", rule.get("dst", "any"))
        protocol = rule.get("protocol", "").lower()
        port = rule.get("port", rule.get("dst_port", "any"))

        if src == "any" and dst == "any" and action == "allow":
            findings.append({
                "rule": rule.get("id", rule.get("name", "")),
                "issue": "检测到Allow-any-any规则",
                "severity": "CRITICAL",
                "recommendation": "限制到特定源/目标",
            })

        if protocol in ("modbus", "enip", "s7comm") and not rule.get("dpi_enabled", False):
            findings.append({
                "rule": rule.get("id", ""),
                "issue": f"{protocol}未启用DPI",
                "severity": "HIGH",
                "recommendation": f"为{protocol}启用深度包检测",
            })

        if protocol == "modbus":
            allowed_funcs = rule.get("allowed_functions", [])
            risky = [f for f in allowed_funcs if f in RISKY_MODBUS_FUNCTIONS]
            if risky:
                findings.append({
                    "rule": rule.get("id", ""),
                    "issue": f"允许的写入功能码: {risky}",
                    "severity": "HIGH",
                    "detail": {fc: RISKY_MODBUS_FUNCTIONS[fc] for fc in risky},
                })

        if action == "allow" and not rule.get("logging", False):
            findings.append({
                "rule": rule.get("id", ""),
                "issue": "允许规则未启用日志记录",
                "severity": "MEDIUM",
            })

    has_deny_all = any(r.get("action", "").lower() == "deny" and
                       r.get("source", "any") == "any" and
                       r.get("destination", "any") == "any" for r in rule_list)
    if not has_deny_all:
        findings.append({
            "issue": "未找到默认拒绝所有规则",
            "severity": "CRITICAL",
            "recommendation": "添加拒绝所有作为最后一条规则",
        })

    return findings


def analyze_ot_traffic_log(log_path):
    """分析OT网络流量日志中的异常情况。"""
    with open(log_path) as f:
        entries = json.load(f)
    items = entries if isinstance(entries, list) else entries.get("flows", [])

    by_protocol = Counter()
    by_src = Counter()
    anomalies = []

    for entry in items:
        proto = entry.get("protocol", entry.get("app_protocol", "unknown")).lower()
        by_protocol[proto] += 1
        by_src[entry.get("src_ip", "unknown")] += 1

        port = entry.get("dst_port", 0)
        if proto == "modbus" and port != 502:
            anomalies.append({"type": "non_standard_port", "protocol": proto,
                              "port": port, "severity": "HIGH"})

        if entry.get("action", "").lower() == "denied":
            anomalies.append({
                "type": "denied_connection",
                "src": entry.get("src_ip", ""),
                "dst": entry.get("dst_ip", ""),
                "protocol": proto,
                "severity": "MEDIUM",
            })

    return {
        "total_flows": len(items),
        "by_protocol": dict(by_protocol),
        "unique_sources": len(by_src),
        "anomalies": anomalies[:50],
        "anomaly_count": len(anomalies),
    }


def generate_zone_rules(zone_config):
    """根据区域配置生成Tofino防火墙规则。"""
    rules = []
    zones = zone_config.get("zones", [])
    for zone in zones:
        zone_name = zone.get("name", "")
        allowed_protocols = zone.get("allowed_protocols", [])
        plc_ips = zone.get("plc_ips", [])
        hmi_ips = zone.get("hmi_ips", [])
        eng_ips = zone.get("engineering_ips", [])

        for proto in allowed_protocols:
            proto_info = OT_PROTOCOLS.get(proto, {})
            port = proto_info.get("port", "any")
            for hmi in hmi_ips:
                for plc in plc_ips:
                    rules.append({
                        "zone": zone_name,
                        "action": "allow",
                        "source": hmi,
                        "destination": plc,
                        "protocol": proto,
                        "port": port,
                        "dpi_enabled": proto_info.get("dpi", False),
                        "logging": True,
                    })
            if proto == "modbus":
                for eng in eng_ips:
                    for plc in plc_ips:
                        rules.append({
                            "zone": zone_name,
                            "action": "allow",
                            "source": eng,
                            "destination": plc,
                            "protocol": "modbus",
                            "port": 502,
                            "dpi_enabled": True,
                            "allowed_functions": [1, 2, 3, 4],
                            "logging": True,
                            "comment": "工程只读Modbus",
                        })

    rules.append({"action": "deny", "source": "any", "destination": "any",
                  "protocol": "any", "logging": True, "comment": "默认拒绝所有"})
    return rules


def main():
    parser = argparse.ArgumentParser(description="Tofino ICS防火墙代理")
    parser.add_argument("--rules", help="要审计的防火墙规则JSON")
    parser.add_argument("--traffic-log", help="OT流量日志JSON")
    parser.add_argument("--zone-config", help="用于规则生成的区域配置JSON")
    parser.add_argument("--action", choices=["audit", "traffic", "generate", "full"],
                        default="full")
    parser.add_argument("--output", default="tofino_ics_firewall_report.json")
    args = parser.parse_args()

    report = {"generated_at": datetime.utcnow().isoformat(), "results": {}}

    if args.action in ("audit", "full") and args.rules:
        findings = audit_firewall_rules(args.rules)
        report["results"]["audit"] = findings
        critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        print(f"[+] 审计: {len(findings)} 个发现, {critical} 个严重")

    if args.action in ("traffic", "full") and args.traffic_log:
        result = analyze_ot_traffic_log(args.traffic_log)
        report["results"]["traffic"] = result
        print(f"[+] 流量: {result['total_flows']} 个流, {result['anomaly_count']} 个异常")

    if args.action in ("generate", "full") and args.zone_config:
        with open(args.zone_config) as f:
            zc = json.load(f)
        rules = generate_zone_rules(zc)
        report["results"]["generated_rules"] = rules
        print(f"[+] 已生成 {len(rules)} 条防火墙规则")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

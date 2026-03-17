#!/usr/bin/env python3
"""OT网络分段代理 - 审计IT/OT边界、防火墙规则和区域合规性。"""

import json
import argparse
import logging
import subprocess
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

PURDUE_ZONES = {
    "level_0": {"name": "过程层", "description": "现场设备、传感器、执行器"},
    "level_1": {"name": "控制层", "description": "PLC、RTU、安全系统"},
    "level_2": {"name": "监控层", "description": "HMI、SCADA、工程师工作站"},
    "level_3": {"name": "运营层", "description": "历史服务器、OT域服务"},
    "level_3.5": {"name": "DMZ", "description": "IT/OT非军事化区"},
    "level_4": {"name": "企业层", "description": "IT网络、业务系统"},
    "level_5": {"name": "外部", "description": "互联网、云服务"},
}


def scan_zone_hosts(subnet):
    """通过nmap ping扫描发现OT区域中的主机。"""
    cmd = ["nmap", "-sn", subnet, "-oX", "-"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    hosts = []
    import re
    for match in re.finditer(r'addr="(\d+\.\d+\.\d+\.\d+)"', result.stdout):
        hosts.append(match.group(1))
    return hosts


def check_firewall_rules(firewall_config_file):
    """解析防火墙规则以检查IT/OT边界执行情况。"""
    findings = []
    try:
        with open(firewall_config_file) as f:
            rules = json.load(f)
        for rule in rules:
            if rule.get("action") == "permit":
                src_zone = rule.get("source_zone", "")
                dst_zone = rule.get("destination_zone", "")
                if src_zone in ("enterprise", "external") and dst_zone in ("control", "process"):
                    findings.append({
                        "rule_id": rule.get("id", ""),
                        "issue": f"从{src_zone}区到{dst_zone}区的直接访问",
                        "severity": "critical",
                        "recommendation": "通过带应用代理的DMZ路由",
                    })
                if rule.get("protocol") == "any" or rule.get("port") == "any":
                    findings.append({
                        "rule_id": rule.get("id", ""),
                        "issue": "过于宽松的规则（任意协议/端口）",
                        "severity": "high",
                        "recommendation": "限制为特定OT协议（Modbus/TCP 502、EtherNet/IP 44818）",
                    })
    except (FileNotFoundError, json.JSONDecodeError):
        findings.append({"issue": "防火墙配置未找到或无效", "severity": "critical"})
    return findings


def check_ot_protocol_exposure(target_subnet):
    """检查网络上暴露的OT协议。"""
    ot_ports = {"502": "Modbus", "102": "S7comm", "44818": "EtherNet/IP",
                "20000": "DNP3", "4840": "OPC-UA", "2222": "EtherNet/IP-explicit"}
    port_list = ",".join(ot_ports.keys())
    cmd = ["nmap", "-sS", "-p", port_list, target_subnet, "--open", "-oX", "-"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    exposed = []
    import re
    current_host = ""
    for line in result.stdout.split("\n"):
        host_match = re.search(r'addr="(\d+\.\d+\.\d+\.\d+)"', line)
        if host_match:
            current_host = host_match.group(1)
        port_match = re.search(r'portid="(\d+)".*state="open"', line)
        if port_match and current_host:
            port = port_match.group(1)
            exposed.append({
                "host": current_host, "port": int(port),
                "protocol": ot_ports.get(port, "unknown"),
                "risk": "high" if port in ("502", "102") else "medium",
            })
    return exposed


def audit_zone_compliance(zone_config):
    """根据Purdue模型审计区域分配合规性。"""
    findings = []
    for zone_id, zone_data in zone_config.items():
        if zone_id not in PURDUE_ZONES:
            findings.append({"zone": zone_id, "issue": "非标准区域", "severity": "medium"})
            continue
        hosts = zone_data.get("hosts", [])
        for host in hosts:
            if host.get("type") == "workstation" and zone_id in ("level_0", "level_1"):
                findings.append({"zone": zone_id, "host": host.get("ip"), "issue": "控制/过程区中存在工作站", "severity": "high"})
            if host.get("internet_access") and zone_id in ("level_0", "level_1", "level_2"):
                findings.append({"zone": zone_id, "host": host.get("ip"), "issue": "OT区存在互联网访问", "severity": "critical"})
    return findings


def generate_report(fw_findings, ot_exposure, zone_findings, zone_config):
    all_findings = fw_findings + zone_findings
    critical = sum(1 for f in all_findings if f.get("severity") == "critical")
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "framework": "IEC 62443 / Purdue模型",
        "zones_defined": len(zone_config) if zone_config else 0,
        "firewall_findings": fw_findings,
        "ot_protocol_exposure": ot_exposure,
        "zone_compliance_findings": zone_findings,
        "total_findings": len(all_findings),
        "critical_findings": critical,
    }
    return report


def main():
    parser = argparse.ArgumentParser(description="OT网络分段审计代理")
    parser.add_argument("--firewall-config", help="JSON防火墙规则配置文件")
    parser.add_argument("--zone-config", help="JSON区域配置文件")
    parser.add_argument("--scan-subnet", help="要扫描协议暴露情况的OT子网")
    parser.add_argument("--output", default="ot_segmentation_report.json")
    args = parser.parse_args()

    fw_findings = check_firewall_rules(args.firewall_config) if args.firewall_config else []
    ot_exposure = check_ot_protocol_exposure(args.scan_subnet) if args.scan_subnet else []
    zone_config = {}
    zone_findings = []
    if args.zone_config:
        with open(args.zone_config) as f:
            zone_config = json.load(f)
        zone_findings = audit_zone_compliance(zone_config)
    report = generate_report(fw_findings, ot_exposure, zone_findings, zone_config)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("OT分段: %d个发现（%d个严重），%d个暴露OT端口",
                report["total_findings"], report["critical_findings"], len(ot_exposure))
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()

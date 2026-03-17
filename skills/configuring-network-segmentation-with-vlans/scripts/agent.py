#!/usr/bin/env python3
"""VLAN 网络分段智能体 - 在托管交换机上配置和审计 VLAN 分段。"""

import json
import logging
import argparse
from datetime import datetime

from netmiko import ConnectHandler
from napalm import get_network_driver

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def connect_netmiko(host, username, password, device_type="cisco_ios"):
    """通过 Netmiko 建立到网络设备的 SSH 连接。"""
    device = {
        "device_type": device_type,
        "host": host,
        "username": username,
        "password": password,
        "timeout": 30,
    }
    conn = ConnectHandler(**device)
    logger.info("Connected to %s (%s)", host, device_type)
    return conn


def get_vlan_config(conn):
    """从交换机获取当前 VLAN 配置。"""
    output = conn.send_command("show vlan brief", use_textfsm=True)
    if isinstance(output, list):
        vlans = []
        for entry in output:
            vlans.append({
                "vlan_id": entry.get("vlan_id", ""),
                "name": entry.get("name", ""),
                "status": entry.get("status", ""),
                "interfaces": entry.get("interfaces", []),
            })
        logger.info("Retrieved %d VLANs", len(vlans))
        return vlans
    return []


def create_vlan(conn, vlan_id, vlan_name):
    """在交换机上创建新 VLAN。"""
    commands = [
        f"vlan {vlan_id}",
        f"name {vlan_name}",
    ]
    output = conn.send_config_set(commands)
    logger.info("Created VLAN %s (%s)", vlan_id, vlan_name)
    return output


def configure_access_port(conn, interface, vlan_id):
    """将交换机端口配置为特定 VLAN 的接入端口。"""
    commands = [
        f"interface {interface}",
        "switchport mode access",
        f"switchport access vlan {vlan_id}",
        "switchport port-security",
        "switchport port-security maximum 2",
        "switchport port-security violation restrict",
        "spanning-tree portfast",
        "spanning-tree bpduguard enable",
    ]
    output = conn.send_config_set(commands)
    logger.info("Configured %s as access port in VLAN %s", interface, vlan_id)
    return output


def configure_trunk_port(conn, interface, allowed_vlans):
    """配置交换机端口为中继端口，含特定允许的 VLAN。"""
    vlan_list = ",".join(str(v) for v in allowed_vlans)
    commands = [
        f"interface {interface}",
        "switchport mode trunk",
        "switchport trunk encapsulation dot1q",
        f"switchport trunk allowed vlan {vlan_list}",
        "switchport trunk native vlan 999",
        "switchport nonegotiate",
    ]
    output = conn.send_config_set(commands)
    logger.info("Configured %s as trunk with VLANs %s", interface, vlan_list)
    return output


def harden_unused_ports(conn, interfaces):
    """关闭未使用端口并将其分配到隔离 VLAN。"""
    commands = []
    for iface in interfaces:
        commands.extend([
            f"interface {iface}",
            "switchport mode access",
            "switchport access vlan 999",
            "shutdown",
        ])
    output = conn.send_config_set(commands)
    logger.info("Hardened %d unused ports", len(interfaces))
    return output


def configure_inter_vlan_acl(conn, acl_name, rules):
    """为 VLAN 间路由配置访问控制列表。"""
    commands = [f"ip access-list extended {acl_name}"]
    for rule in rules:
        commands.append(rule)
    output = conn.send_config_set(commands)
    logger.info("Configured ACL %s with %d rules", acl_name, len(rules))
    return output


def audit_vlan_security(conn):
    """审计 VLAN 配置中的常见安全问题。"""
    findings = []
    vlan_output = conn.send_command("show vlan brief")
    if "VLAN0001" in vlan_output:
        trunk_output = conn.send_command("show interfaces trunk")
        if "1" in trunk_output:
            findings.append({
                "check": "Native VLAN",
                "finding": "中继端口上可能使用默认 VLAN 1 作为本征 VLAN",
                "severity": "Medium",
                "remediation": "将本征 VLAN 更改为未使用的 VLAN（例如 999）",
            })

    port_output = conn.send_command("show interfaces status")
    if "notconnect" in port_output.lower():
        findings.append({
            "check": "Unused Ports",
            "finding": "notconnect 状态的端口可能未加固",
            "severity": "Low",
            "remediation": "分配到隔离 VLAN 并关闭",
        })

    dtp_output = conn.send_command("show dtp")
    if "DESIRABLE" in dtp_output or "AUTO" in dtp_output:
        findings.append({
            "check": "DTP Negotiation",
            "finding": "DTP 协商已启用 - 存在 VLAN 跳跃风险",
            "severity": "High",
            "remediation": "在所有接入端口上设置 'switchport nonegotiate'",
        })

    logger.info("Security audit: %d findings", len(findings))
    return findings


def get_napalm_config(host, username, password, driver="ios"):
    """使用 NAPALM 获取设备配置，支持多厂商。"""
    Driver = get_network_driver(driver)
    device = Driver(host, username, password, timeout=30)
    device.open()
    facts = device.get_facts()
    interfaces = device.get_interfaces()
    vlans = device.get_vlans()
    device.close()
    return {"facts": facts, "interfaces": interfaces, "vlans": vlans}


def generate_report(host, vlans, audit_findings, actions):
    """生成 VLAN 分段审计报告。"""
    report = {
        "device": host,
        "timestamp": datetime.utcnow().isoformat(),
        "vlans": vlans,
        "security_findings": audit_findings,
        "configuration_actions": actions,
    }
    print(f"VLAN 分段报告：{len(vlans)} 个 VLAN，{len(audit_findings)} 个发现")
    return report


def main():
    parser = argparse.ArgumentParser(description="VLAN 网络分段智能体")
    parser.add_argument("--host", required=True, help="交换机管理 IP")
    parser.add_argument("--username", required=True, help="SSH 用户名")
    parser.add_argument("--password", required=True, help="SSH 密码")
    parser.add_argument("--device-type", default="cisco_ios", help="Netmiko 设备类型")
    parser.add_argument("--audit-only", action="store_true", help="仅审计不做变更")
    parser.add_argument("--output", default="vlan_report.json")
    args = parser.parse_args()

    conn = connect_netmiko(args.host, args.username, args.password, args.device_type)
    vlans = get_vlan_config(conn)
    findings = audit_vlan_security(conn)

    actions = []
    if not args.audit_only:
        logger.info("未设置仅审计模式 - 配置变更需要明确的命令")

    report = generate_report(args.host, vlans, findings, actions)
    conn.disconnect()

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("Report saved to %s", args.output)


if __name__ == "__main__":
    main()

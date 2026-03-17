#!/usr/bin/env python3
"""pfSense 防火墙配置智能体 - 通过 pfSense API 管理防火墙规则。"""

import json
import logging
import argparse
from datetime import datetime

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


class PfSenseAPI:
    """pfSense REST API（pfsense-api 包）客户端。"""

    def __init__(self, base_url, api_key, api_secret):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"{api_key} {api_secret}",
            "Content-Type": "application/json",
        })
        self.session.verify = False

    def get(self, endpoint):
        resp = self.session.get(f"{self.base_url}/api/v1/{endpoint}")
        resp.raise_for_status()
        return resp.json()

    def post(self, endpoint, data):
        resp = self.session.post(f"{self.base_url}/api/v1/{endpoint}", json=data)
        resp.raise_for_status()
        return resp.json()

    def put(self, endpoint, data):
        resp = self.session.put(f"{self.base_url}/api/v1/{endpoint}", json=data)
        resp.raise_for_status()
        return resp.json()

    def delete(self, endpoint, data=None):
        resp = self.session.delete(f"{self.base_url}/api/v1/{endpoint}", json=data)
        resp.raise_for_status()
        return resp.json()


def get_firewall_rules(api):
    """从 pfSense 获取所有防火墙规则。"""
    result = api.get("firewall/rule")
    rules = result.get("data", [])
    logger.info("Retrieved %d firewall rules", len(rules))
    return rules


def create_firewall_rule(api, interface, action, protocol, source, destination, dst_port, description):
    """在 pfSense 上创建新的防火墙规则。"""
    rule = {
        "type": action,
        "interface": interface,
        "ipprotocol": "inet",
        "protocol": protocol,
        "src": source,
        "dst": destination,
        "dstport": dst_port,
        "descr": description,
        "top": False,
    }
    result = api.post("firewall/rule", rule)
    logger.info("Created rule: %s %s %s -> %s:%s (%s)",
                action, protocol, source, destination, dst_port, description)
    return result


def create_lan_to_wan_rules(api):
    """创建标准 LAN 到 WAN 出站规则。"""
    rules = [
        ("pass", "tcp", "LAN net", "any", "80", "允许 HTTP 出站"),
        ("pass", "tcp", "LAN net", "any", "443", "允许 HTTPS 出站"),
        ("pass", "udp", "LAN net", "any", "53", "允许 DNS 出站"),
        ("pass", "tcp", "LAN net", "any", "53", "允许 DNS TCP 出站"),
        ("block", "any", "LAN net", "any", "", "阻止所有其他 LAN 出站"),
    ]
    for action, proto, src, dst, port, desc in rules:
        create_firewall_rule(api, "lan", action, proto, src, dst, port, desc)
    logger.info("Created %d LAN-to-WAN rules", len(rules))


def create_dmz_rules(api, dmz_interface="opt1"):
    """创建 DMZ 隔离规则，仅允许入站 Web 流量。"""
    rules = [
        ("pass", "tcp", "any", "DMZ net", "80", "允许 HTTP 到 DMZ Web 服务器"),
        ("pass", "tcp", "any", "DMZ net", "443", "允许 HTTPS 到 DMZ Web 服务器"),
        ("block", "any", "DMZ net", "LAN net", "", "阻止 DMZ 到 LAN"),
        ("pass", "tcp", "DMZ net", "any", "80", "允许 DMZ HTTP 出站用于更新"),
        ("pass", "tcp", "DMZ net", "any", "443", "允许 DMZ HTTPS 出站"),
        ("pass", "udp", "DMZ net", "any", "53", "允许 DMZ DNS"),
    ]
    for action, proto, src, dst, port, desc in rules:
        create_firewall_rule(api, dmz_interface, action, proto, src, dst, port, desc)
    logger.info("Created %d DMZ rules", len(rules))


def create_guest_isolation_rules(api, guest_interface="opt2"):
    """创建访客网络隔离规则——仅互联网访问，无内部访问。"""
    rules = [
        ("block", "any", "GUEST net", "LAN net", "", "阻止访客到 LAN"),
        ("block", "any", "GUEST net", "DMZ net", "", "阻止访客到 DMZ"),
        ("block", "any", "GUEST net", "192.168.0.0/16", "", "阻止访客到 RFC1918"),
        ("block", "any", "GUEST net", "10.0.0.0/8", "", "阻止访客到 RFC1918"),
        ("block", "any", "GUEST net", "172.16.0.0/12", "", "阻止访客到 RFC1918"),
        ("pass", "any", "GUEST net", "any", "", "允许访客访问互联网"),
    ]
    for action, proto, src, dst, port, desc in rules:
        create_firewall_rule(api, guest_interface, action, proto, src, dst, port, desc)
    logger.info("Created %d Guest isolation rules", len(rules))


def configure_nat_port_forward(api, interface, external_port, target_ip, target_port, protocol="tcp"):
    """创建 NAT 端口转发规则。"""
    nat_rule = {
        "interface": interface,
        "protocol": protocol,
        "src": "any",
        "dst": "wanip",
        "dstport": external_port,
        "target": target_ip,
        "local-port": target_port,
        "descr": f"端口转发 {external_port} -> {target_ip}:{target_port}",
    }
    result = api.post("firewall/nat/port_forward", nat_rule)
    logger.info("Created NAT: %s:%s -> %s:%s", interface, external_port, target_ip, target_port)
    return result


def audit_firewall_rules(rules):
    """审计防火墙规则中的常见安全问题。"""
    findings = []
    for i, rule in enumerate(rules):
        if rule.get("src") == "any" and rule.get("dst") == "any" and rule.get("type") == "pass":
            findings.append({
                "rule_index": i,
                "finding": "过于宽松的规则：任意到任意 Pass",
                "severity": "High",
                "rule": rule.get("descr", "无描述"),
            })
        if not rule.get("descr"):
            findings.append({
                "rule_index": i,
                "finding": "无描述的规则",
                "severity": "Low",
                "rule": f"规则 #{i}",
            })
        if rule.get("disabled"):
            findings.append({
                "rule_index": i,
                "finding": "已禁用的规则应审查或删除",
                "severity": "Info",
                "rule": rule.get("descr", "无描述"),
            })
    logger.info("Audit: %d findings across %d rules", len(findings), len(rules))
    return findings


def get_firewall_logs(api, limit=100):
    """获取最近的防火墙日志条目。"""
    result = api.get(f"diagnostics/system_log/firewall?limit={limit}")
    return result.get("data", [])


def generate_report(rules, audit_findings, nat_rules=None):
    """生成 pfSense 防火墙配置报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "total_rules": len(rules),
        "audit_findings": audit_findings,
        "rules_summary": [
            {"interface": r.get("interface", ""), "type": r.get("type", ""),
             "description": r.get("descr", "")}
            for r in rules
        ],
    }
    print(f"PFSENSE 防火墙报告：{len(rules)} 条规则，{len(audit_findings)} 个发现")
    return report


def main():
    parser = argparse.ArgumentParser(description="pfSense 防火墙配置智能体")
    parser.add_argument("--url", required=True, help="pfSense 基础 URL（https://192.168.1.1）")
    parser.add_argument("--api-key", required=True, help="pfSense API 密钥")
    parser.add_argument("--api-secret", required=True, help="pfSense API 密钥")
    parser.add_argument("--audit-only", action="store_true", help="仅审计不做变更")
    parser.add_argument("--setup-dmz", action="store_true", help="创建 DMZ 规则")
    parser.add_argument("--setup-guest", action="store_true", help="创建访客隔离规则")
    parser.add_argument("--output", default="pfsense_report.json")
    args = parser.parse_args()

    api = PfSenseAPI(args.url, args.api_key, args.api_secret)
    rules = get_firewall_rules(api)
    findings = audit_firewall_rules(rules)

    if not args.audit_only:
        if args.setup_dmz:
            create_dmz_rules(api)
        if args.setup_guest:
            create_guest_isolation_rules(api)

    report = generate_report(rules, findings)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("Report saved to %s", args.output)


if __name__ == "__main__":
    main()

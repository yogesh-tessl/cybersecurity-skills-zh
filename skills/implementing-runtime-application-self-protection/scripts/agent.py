#!/usr/bin/env python3
"""RASP 代理 - 审计运行时应用保护配置、攻击日志和覆盖范围。"""

import json
import argparse
import logging
import os
import re
from collections import defaultdict
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

OWASP_TOP10_CHECKS = {
    "sqli": {"name": "SQL 注入", "owasp": "A03:2021", "hook": "sql_query"},
    "cmdi": {"name": "命令注入", "owasp": "A03:2021", "hook": "command_exec"},
    "ssrf": {"name": "服务端请求伪造（SSRF）", "owasp": "A10:2021", "hook": "http_request"},
    "path_traversal": {"name": "路径遍历", "owasp": "A01:2021", "hook": "file_open"},
    "xxe": {"name": "XML 外部实体（XXE）", "owasp": "A05:2021", "hook": "xml_parse"},
    "deserialization": {"name": "不安全反序列化", "owasp": "A08:2021", "hook": "deserialize"},
    "xss": {"name": "跨站脚本（XSS）", "owasp": "A03:2021", "hook": "response_write"},
    "ldap_injection": {"name": "LDAP 注入", "owasp": "A03:2021", "hook": "ldap_query"},
    "rce": {"name": "远程代码执行（RCE）", "owasp": "A03:2021", "hook": "code_eval"},
}


def parse_rasp_config(config_file):
    """解析 OpenRASP 或 RASP 代理配置文件。"""
    with open(config_file) as f:
        return json.load(f)


def audit_rasp_policy(config):
    """对照 OWASP Top 10 覆盖范围审计 RASP 检测策略。"""
    findings = []
    enabled_checks = config.get("detection_plugins", {})
    for check_id, check_info in OWASP_TOP10_CHECKS.items():
        plugin = enabled_checks.get(check_id, {})
        if not plugin.get("enabled", False):
            findings.append({
                "check": check_id, "name": check_info["name"],
                "owasp": check_info["owasp"], "status": "disabled",
                "severity": "high",
                "recommendation": f"启用 {check_info['name']} 检测插件",
            })
        elif plugin.get("action", "log") != "block":
            findings.append({
                "check": check_id, "name": check_info["name"],
                "owasp": check_info["owasp"], "status": "monitor_only",
                "severity": "medium",
                "recommendation": f"将 {check_info['name']} 从监控模式切换为阻断模式",
            })
    block_mode = config.get("global_action", "log")
    if block_mode == "log":
        findings.append({
            "check": "global_mode", "status": "monitor_only",
            "severity": "high",
            "recommendation": "基线期后将 RASP 从监控模式切换为阻断模式",
        })
    return findings


def analyze_attack_logs(log_file, limit=10000):
    """分析 RASP 攻击检测日志。"""
    attacks = []
    by_type = defaultdict(int)
    by_source = defaultdict(int)
    blocked = 0
    try:
        with open(log_file) as f:
            for i, line in enumerate(f):
                if i >= limit:
                    break
                try:
                    event = json.loads(line)
                    attack_type = event.get("attack_type", "unknown")
                    by_type[attack_type] += 1
                    by_source[event.get("client_ip", "")] += 1
                    if event.get("action") == "block":
                        blocked += 1
                    attacks.append(event)
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        logger.warning("RASP 日志文件未找到：%s", log_file)
    return {
        "total_attacks": len(attacks),
        "blocked": blocked,
        "block_rate": round(blocked / max(len(attacks), 1) * 100, 1),
        "by_attack_type": dict(sorted(by_type.items(), key=lambda x: x[1], reverse=True)),
        "top_sources": dict(sorted(by_source.items(), key=lambda x: x[1], reverse=True)[:10]),
    }


def check_agent_health(config):
    """验证 RASP 代理部署健康状态。"""
    findings = []
    if not config.get("agent_version"):
        findings.append({"issue": "代理版本未知", "severity": "medium"})
    if config.get("cpu_limit_percent", 100) > 10:
        findings.append({
            "issue": f"CPU 限制设置为 {config.get('cpu_limit_percent')}%（建议 < 5%）",
            "severity": "low",
        })
    if not config.get("siem_integration", {}).get("enabled"):
        findings.append({
            "issue": "未配置 SIEM 日志转发",
            "severity": "high",
            "recommendation": "启用 syslog 或 webhook 转发到 SIEM",
        })
    return findings


def calculate_coverage(config):
    """计算 OWASP Top 10 覆盖率百分比。"""
    enabled_checks = config.get("detection_plugins", {})
    covered = sum(1 for check_id in OWASP_TOP10_CHECKS if enabled_checks.get(check_id, {}).get("enabled"))
    return {
        "total_checks": len(OWASP_TOP10_CHECKS),
        "enabled": covered,
        "coverage_percent": round(covered / len(OWASP_TOP10_CHECKS) * 100, 1),
    }


def generate_report(policy_findings, attack_analysis, health_findings, coverage, config):
    all_findings = policy_findings + health_findings
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "rasp_agent": config.get("agent_type", "openrasp"),
        "agent_version": config.get("agent_version", "unknown"),
        "global_mode": config.get("global_action", "log"),
        "owasp_coverage": coverage,
        "policy_findings": policy_findings,
        "attack_analysis": attack_analysis,
        "health_findings": health_findings,
        "total_findings": len(all_findings),
        "critical_findings": sum(1 for f in all_findings if f.get("severity") == "critical"),
    }


def main():
    parser = argparse.ArgumentParser(description="RASP 安全审计代理")
    parser.add_argument("--config", required=True, help="RASP 代理配置 JSON 文件")
    parser.add_argument("--attack-log", help="RASP 攻击日志文件（JSON lines 格式）")
    parser.add_argument("--output", default="rasp_audit_report.json")
    args = parser.parse_args()

    config = parse_rasp_config(args.config)
    policy_findings = audit_rasp_policy(config)
    attack_analysis = analyze_attack_logs(args.attack_log) if args.attack_log else {}
    health_findings = check_agent_health(config)
    coverage = calculate_coverage(config)
    report = generate_report(policy_findings, attack_analysis, health_findings, coverage, config)
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("RASP 审计：OWASP 覆盖率 %.1f%%，%d 个发现，模式：%s",
                coverage["coverage_percent"], report["total_findings"], config.get("global_action", "log"))
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
ZTNA 部署就绪性评估与 ZPA 配置验证器

本脚本对 Zscaler Private Access（ZPA）实施进行部署前检查，
验证现有配置，并生成部署就绪性报告。
"""

import json
import csv
import socket
import ssl
import subprocess
import sys
import ipaddress
from datetime import datetime
from pathlib import Path
from typing import Optional


def check_dns_resolution(fqdn: str) -> dict:
    """验证应用程序 FQDN 的 DNS 解析。"""
    result = {"fqdn": fqdn, "resolved": False, "addresses": [], "error": None}
    try:
        addresses = socket.getaddrinfo(fqdn, None)
        result["resolved"] = True
        result["addresses"] = list(set(addr[4][0] for addr in addresses))
    except socket.gaierror as e:
        result["error"] = str(e)
    return result


def check_port_connectivity(host: str, port: int, timeout: int = 5) -> dict:
    """测试到应用程序端点的 TCP 连通性。"""
    result = {
        "host": host,
        "port": port,
        "reachable": False,
        "latency_ms": None,
        "error": None,
    }
    start = datetime.now()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        elapsed = (datetime.now() - start).total_seconds() * 1000
        result["reachable"] = True
        result["latency_ms"] = round(elapsed, 2)
        sock.close()
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        result["error"] = str(e)
    return result


def check_tls_certificate(host: str, port: int = 443) -> dict:
    """验证 HTTPS 应用程序的 TLS 证书。"""
    result = {
        "host": host,
        "port": port,
        "valid": False,
        "issuer": None,
        "subject": None,
        "expiry": None,
        "days_remaining": None,
        "error": None,
    }
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["valid"] = True
                result["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                result["subject"] = dict(x[0] for x in cert.get("subject", []))
                expiry_str = cert.get("notAfter", "")
                if expiry_str:
                    expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                    result["expiry"] = expiry.isoformat()
                    result["days_remaining"] = (expiry - datetime.utcnow()).days
    except Exception as e:
        result["error"] = str(e)
    return result


def validate_app_segment_config(config: dict) -> list:
    """根据最佳实践验证应用程序分段配置。"""
    issues = []

    if not config.get("name"):
        issues.append({"severity": "critical", "message": "缺少应用程序分段名称"})

    domains = config.get("domains", [])
    ips = config.get("ip_addresses", [])
    if not domains and not ips:
        issues.append({
            "severity": "critical",
            "message": "未为分段定义域名或 IP 地址"
        })

    ports = config.get("tcp_ports", []) + config.get("udp_ports", [])
    if not ports:
        issues.append({"severity": "critical", "message": "未为分段定义端口"})

    for port_range in config.get("tcp_ports", []):
        if "-" in str(port_range):
            start, end = port_range.split("-")
            if int(end) - int(start) > 100:
                issues.append({
                    "severity": "warning",
                    "message": f"端口范围 {port_range} 过宽，违反最小权限原则，建议缩小范围"
                })

    if not config.get("server_group"):
        issues.append({
            "severity": "warning",
            "message": "未分配服务器组，未配置高可用性"
        })

    for ip in ips:
        try:
            network = ipaddress.ip_network(ip, strict=False)
            if network.prefixlen < 24:
                issues.append({
                    "severity": "warning",
                    "message": f"IP 范围 {ip}（/{network.prefixlen}）过宽，建议缩小到具体主机"
                })
        except ValueError:
            pass

    if config.get("bypass_type") == "always":
        issues.append({
            "severity": "critical",
            "message": "旁路设置为「始终」，流量将不会被检查"
        })

    return issues


def validate_access_policy(policy: dict) -> list:
    """验证访问策略配置。"""
    issues = []

    if not policy.get("name"):
        issues.append({"severity": "critical", "message": "缺少策略名称"})

    if not policy.get("conditions"):
        issues.append({
            "severity": "critical",
            "message": "未定义条件，策略将授予不受限制的访问权限"
        })

    conditions = policy.get("conditions", {})
    if not conditions.get("user_groups") and not conditions.get("users"):
        issues.append({
            "severity": "warning",
            "message": "没有用户或组条件，建议按组限制访问"
        })

    if not conditions.get("posture_profiles"):
        issues.append({
            "severity": "warning",
            "message": "未附加设备姿态配置文件，非受管设备可能访问"
        })

    if policy.get("action") == "allow" and not conditions.get("saml_attributes"):
        issues.append({
            "severity": "info",
            "message": "建议添加 SAML 属性条件以实现更细粒度的访问控制"
        })

    app_segments = policy.get("app_segments", [])
    if len(app_segments) > 20:
        issues.append({
            "severity": "warning",
            "message": f"策略涵盖 {len(app_segments)} 个分段，建议拆分以提高可管理性"
        })

    return issues


def generate_app_inventory_csv(apps: list, output_path: str) -> str:
    """生成用于 ZPA 迁移规划的应用程序 CSV 清单。"""
    fieldnames = [
        "app_name", "fqdn", "ip_address", "port", "protocol",
        "user_groups", "criticality", "current_access_method",
        "migration_wave", "zpa_segment_name", "status"
    ]
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for app in apps:
            writer.writerow({field: app.get(field, "") for field in fieldnames})
    return output_path


def assess_deployment_readiness(config: dict) -> dict:
    """执行全面的部署就绪性评估。"""
    report = {
        "timestamp": datetime.now().isoformat(),
        "overall_status": "ready",
        "checks": [],
        "summary": {"critical": 0, "warning": 0, "info": 0, "passed": 0},
    }

    # 检查身份提供商配置
    idp = config.get("identity_provider", {})
    if idp.get("type") in ["saml", "oidc"]:
        report["checks"].append({
            "category": "身份提供商",
            "check": "IdP 类型已配置",
            "status": "passed",
            "details": f"类型: {idp['type']}"
        })
        report["summary"]["passed"] += 1
    else:
        report["checks"].append({
            "category": "身份提供商",
            "check": "IdP 类型已配置",
            "status": "critical",
            "details": "未配置 IdP 集成"
        })
        report["summary"]["critical"] += 1

    if idp.get("scim_enabled"):
        report["checks"].append({
            "category": "身份提供商",
            "check": "SCIM 配置已启用",
            "status": "passed",
            "details": "自动用户/组同步已激活"
        })
        report["summary"]["passed"] += 1
    else:
        report["checks"].append({
            "category": "身份提供商",
            "check": "SCIM 配置已启用",
            "status": "warning",
            "details": "没有 SCIM 则需要手动管理用户"
        })
        report["summary"]["warning"] += 1

    # 检查应用连接器
    connectors = config.get("app_connectors", [])
    if len(connectors) >= 2:
        report["checks"].append({
            "category": "应用连接器",
            "check": "高可用性",
            "status": "passed",
            "details": f"已部署 {len(connectors)} 个连接器"
        })
        report["summary"]["passed"] += 1
    elif len(connectors) == 1:
        report["checks"].append({
            "category": "应用连接器",
            "check": "高可用性",
            "status": "warning",
            "details": "仅部署了单个连接器，建议至少部署 2 个以实现高可用"
        })
        report["summary"]["warning"] += 1
    else:
        report["checks"].append({
            "category": "应用连接器",
            "check": "高可用性",
            "status": "critical",
            "details": "未配置应用连接器"
        })
        report["summary"]["critical"] += 1

    # 检查应用程序分段
    segments = config.get("app_segments", [])
    for seg in segments:
        seg_issues = validate_app_segment_config(seg)
        for issue in seg_issues:
            report["checks"].append({
                "category": f"应用分段: {seg.get('name', 'unknown')}",
                "check": issue["message"],
                "status": issue["severity"],
                "details": ""
            })
            report["summary"][issue["severity"]] += 1
        if not seg_issues:
            report["summary"]["passed"] += 1

    # 检查访问策略
    policies = config.get("access_policies", [])
    if not policies:
        report["checks"].append({
            "category": "访问策略",
            "check": "已定义策略",
            "status": "critical",
            "details": "未配置访问策略"
        })
        report["summary"]["critical"] += 1
    for pol in policies:
        pol_issues = validate_access_policy(pol)
        for issue in pol_issues:
            report["checks"].append({
                "category": f"策略: {pol.get('name', 'unknown')}",
                "check": issue["message"],
                "status": issue["severity"],
                "details": ""
            })
            report["summary"][issue["severity"]] += 1
        if not pol_issues:
            report["summary"]["passed"] += 1

    # 检查 SIEM 集成
    siem = config.get("siem_integration", {})
    if siem.get("enabled"):
        report["checks"].append({
            "category": "监控",
            "check": "SIEM 集成",
            "status": "passed",
            "details": f"正在流式传输至 {siem.get('type', 'unknown')}"
        })
        report["summary"]["passed"] += 1
    else:
        report["checks"].append({
            "category": "监控",
            "check": "SIEM 集成",
            "status": "warning",
            "details": "无 SIEM 集成，访问事件未集中监控"
        })
        report["summary"]["warning"] += 1

    if report["summary"]["critical"] > 0:
        report["overall_status"] = "not_ready"
    elif report["summary"]["warning"] > 3:
        report["overall_status"] = "ready_with_warnings"

    return report


def connectivity_scan(targets: list) -> list:
    """从应用连接器视角扫描应用程序端点连通性。"""
    results = []
    for target in targets:
        host = target.get("host", "")
        ports = target.get("ports", [])

        dns_result = check_dns_resolution(host) if not host.replace(".", "").isdigit() else None

        for port in ports:
            conn_result = check_port_connectivity(host, port)
            tls_result = None
            if port == 443:
                tls_result = check_tls_certificate(host, port)

            results.append({
                "host": host,
                "port": port,
                "dns": dns_result,
                "connectivity": conn_result,
                "tls": tls_result,
            })
    return results


def generate_migration_plan(apps: list) -> dict:
    """生成分阶段的 VPN 转 ZTNA 迁移计划。"""
    waves = {
        "wave_1": {"name": "低风险 Web 应用", "apps": [], "duration_weeks": 2},
        "wave_2": {"name": "业务关键 Web 应用", "apps": [], "duration_weeks": 3},
        "wave_3": {"name": "非 Web TCP/UDP 应用", "apps": [], "duration_weeks": 3},
        "wave_4": {"name": "遗留应用", "apps": [], "duration_weeks": 4},
    }

    for app in apps:
        criticality = app.get("criticality", "medium").lower()
        protocol = app.get("protocol", "https").lower()
        legacy = app.get("is_legacy", False)

        if legacy:
            waves["wave_4"]["apps"].append(app)
        elif protocol not in ["http", "https"]:
            waves["wave_3"]["apps"].append(app)
        elif criticality in ["high", "critical"]:
            waves["wave_2"]["apps"].append(app)
        else:
            waves["wave_1"]["apps"].append(app)

    total_weeks = sum(w["duration_weeks"] for w in waves.values())
    return {
        "total_duration_weeks": total_weeks,
        "waves": waves,
        "generated": datetime.now().isoformat(),
    }


def main():
    """运行 ZTNA 部署就绪性评估。"""
    import argparse

    parser = argparse.ArgumentParser(
        description="ZPA 部署就绪性评估工具"
    )
    parser.add_argument(
        "--config", type=str, help="ZPA 配置 JSON 文件路径"
    )
    parser.add_argument(
        "--scan", type=str, help="用于连通性扫描的目标 JSON 文件路径"
    )
    parser.add_argument(
        "--inventory", type=str, help="用于生成 CSV 的应用清单 JSON 文件路径"
    )
    parser.add_argument(
        "--migrate", type=str, help="用于迁移规划的应用列表 JSON 文件路径"
    )
    parser.add_argument(
        "--output", type=str, default="report.json", help="输出文件路径"
    )
    args = parser.parse_args()

    if args.config:
        with open(args.config) as f:
            config = json.load(f)
        report = assess_deployment_readiness(config)
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"就绪性报告: {report['overall_status']}")
        print(f"  严重问题: {report['summary']['critical']}")
        print(f"  警告: {report['summary']['warning']}")
        print(f"  通过: {report['summary']['passed']}")
        print(f"报告已保存至 {args.output}")

    elif args.scan:
        with open(args.scan) as f:
            targets = json.load(f)
        results = connectivity_scan(targets)
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        reachable = sum(1 for r in results if r["connectivity"]["reachable"])
        print(f"扫描完成: {reachable}/{len(results)} 个端点可达")
        print(f"结果已保存至 {args.output}")

    elif args.inventory:
        with open(args.inventory) as f:
            apps = json.load(f)
        csv_path = args.output.replace(".json", ".csv")
        generate_app_inventory_csv(apps, csv_path)
        print(f"清单 CSV 已保存至 {csv_path}")

    elif args.migrate:
        with open(args.migrate) as f:
            apps = json.load(f)
        plan = generate_migration_plan(apps)
        with open(args.output, "w") as f:
            json.dump(plan, f, indent=2)
        for wave_id, wave in plan["waves"].items():
            print(f"  {wave_id}: {wave['name']} - {len(wave['apps'])} 个应用（{wave['duration_weeks']} 周）")
        print(f"迁移计划已保存至 {args.output}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()

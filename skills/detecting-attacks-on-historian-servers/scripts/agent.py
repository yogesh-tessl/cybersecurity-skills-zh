#!/usr/bin/env python3
"""ICS/SCADA环境的历史数据服务器攻击检测代理。"""

import json
import sys
import argparse
import socket
from datetime import datetime

try:
    import requests
except ImportError:
    print("安装依赖: pip install requests")
    sys.exit(1)


HISTORIAN_PORTS = {
    5450: "OSIsoft PI AF",
    5457: "OSIsoft PI Data Archive",
    5459: "OSIsoft PI Web API",
    1433: "SQL Server (Wonderware/FactoryTalk)",
    3306: "MySQL (Ignition)",
    8088: "Ignition Gateway",
    443: "HTTPS (PI Web API / Ignition)",
}


def scan_historian_ports(host):
    """扫描暴露的历史数据服务器服务端口。"""
    results = []
    for port, service in HISTORIAN_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            status = sock.connect_ex((host, port)) == 0
            sock.close()
            result = {"host": host, "port": port, "service": service, "open": status}
            if status:
                result["finding"] = f"历史数据服务器端口 {port} ({service}) 可访问"
                result["severity"] = "HIGH"
            results.append(result)
        except socket.error:
            pass
    return results


def check_pi_web_api(host, username=None, password=None):
    """检查OSIsoft PI Web API的身份验证和配置问题。"""
    base = f"https://{host}/piwebapi"
    auth = (username, password) if username else None
    results = {"host": host, "checks": []}

    try:
        resp = requests.get(f"{base}/system", auth=auth, verify=False, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            results["product_version"] = data.get("ProductTitle", "")
            results["checks"].append({
                "check": "PI Web API 可访问",
                "status": "PASS" if auth else "FAIL",
                "detail": "已启用匿名访问" if not auth and resp.status_code == 200 else "",
                "severity": "CRITICAL" if not auth else "INFO",
            })
    except requests.exceptions.ConnectionError:
        results["checks"].append({"check": "PI Web API", "status": "UNREACHABLE"})
    except Exception as e:
        results["error"] = str(e)

    try:
        resp = requests.get(f"{base}/points", auth=auth, verify=False,
                            params={"maxCount": 10}, timeout=10)
        if resp.status_code == 200:
            points = resp.json().get("Items", [])
            results["exposed_points"] = len(points)
            results["sample_points"] = [p.get("Name", "") for p in points[:5]]
            if not auth:
                results["checks"].append({
                    "check": "无需认证即可访问点数据",
                    "status": "FAIL",
                    "severity": "CRITICAL",
                })
    except Exception:
        pass

    return results


def check_ignition_gateway(host, port=8088):
    """检查Inductive Automation Ignition网关状态。"""
    results = {"host": host, "port": port}
    try:
        resp = requests.get(f"http://{host}:{port}/StatusPing", timeout=10)
        if resp.status_code == 200:
            results["gateway_accessible"] = True
            results["response"] = resp.text[:200]

        resp2 = requests.get(f"http://{host}:{port}/system/gwinfo", timeout=10)
        if resp2.status_code == 200:
            results["gateway_info_exposed"] = True
            results["finding"] = "Ignition网关信息页面可访问"
            results["severity"] = "HIGH"
    except Exception as e:
        results["error"] = str(e)
    return results


def analyze_historian_logs(log_entries):
    """分析历史数据服务器访问日志以查找攻击指标。"""
    findings = []
    failed_logins = {}
    bulk_reads = {}

    for entry in log_entries:
        if entry.get("event_type") == "login_failed":
            src = entry.get("src_ip", "")
            failed_logins[src] = failed_logins.get(src, 0) + 1
        if entry.get("event_type") == "data_read" and entry.get("point_count", 0) > 1000:
            src = entry.get("src_ip", "")
            bulk_reads[src] = bulk_reads.get(src, 0) + entry["point_count"]

    for ip, count in failed_logins.items():
        if count > 5:
            findings.append({
                "ip": ip,
                "issue": f"暴力破解尝试: {count} 次登录失败",
                "severity": "HIGH",
            })

    for ip, points in bulk_reads.items():
        if points > 10000:
            findings.append({
                "ip": ip,
                "issue": f"批量数据外泄: 读取 {points} 个数据点",
                "severity": "CRITICAL",
            })

    return findings


def run_audit(args):
    """执行历史数据服务器攻击检测审计。"""
    print(f"\n{'='*60}")
    print(f"  历史数据服务器攻击检测")
    print(f"  生成时间: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.host:
        port_scan = scan_historian_ports(args.host)
        open_ports = [p for p in port_scan if p.get("open")]
        report["port_scan"] = port_scan
        print(f"--- 历史数据服务器端口扫描 ({args.host}) ---")
        for p in open_ports:
            print(f"  [{p.get('severity','INFO')}] 端口 {p['port']}: {p['service']}")
        if not open_ports:
            print("  未检测到历史数据服务器端口")

    if args.pi_host:
        pi = check_pi_web_api(args.pi_host, args.pi_user, args.pi_pass)
        report["pi_web_api"] = pi
        print(f"\n--- PI WEB API 检查 ---")
        for c in pi.get("checks", []):
            print(f"  [{c.get('severity','INFO')}] {c['check']}: {c['status']}")

    if args.ignition_host:
        ign = check_ignition_gateway(args.ignition_host, args.ignition_port or 8088)
        report["ignition_gateway"] = ign
        print(f"\n--- IGNITION 网关检查 ---")
        print(f"  可访问: {ign.get('gateway_accessible', False)}")
        if ign.get("finding"):
            print(f"  [{ign['severity']}] {ign['finding']}")

    return report


def main():
    parser = argparse.ArgumentParser(description="历史数据服务器攻击检测代理")
    parser.add_argument("--host", help="要扫描的历史数据服务器")
    parser.add_argument("--pi-host", help="OSIsoft PI Web API主机")
    parser.add_argument("--pi-user", help="PI用户名")
    parser.add_argument("--pi-pass", help="PI密码")
    parser.add_argument("--ignition-host", help="Ignition网关主机")
    parser.add_argument("--ignition-port", type=int, default=8088)
    parser.add_argument("--output", help="将报告保存为JSON文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

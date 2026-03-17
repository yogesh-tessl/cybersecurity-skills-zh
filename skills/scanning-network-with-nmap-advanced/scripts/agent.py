#!/usr/bin/env python3
"""使用 python-nmap 进行授权评估的自动化网络扫描 Agent。"""

import nmap
import json
import csv
import sys
import os
import argparse
from datetime import datetime


def discover_hosts(scanner, target, timing="T4"):
    """使用多种探测技术进行主机发现。"""
    print(f"[*] 正在发现 {target} 上的在线主机...")
    scanner.scan(hosts=target, arguments=f"-sn -PE -PP -PS22,80,443,445,3389 -{timing}")
    hosts = []
    for host in scanner.all_hosts():
        state = scanner[host].state()
        if state == "up":
            hosts.append(host)
            hostnames = [h["name"] for h in scanner[host].hostnames() if h["name"]]
            hostname_str = ", ".join(hostnames) if hostnames else "N/A"
            print(f"  [+] {host} ({hostname_str}) - {state}")
    print(f"[*] 发现 {len(hosts)} 台在线主机")
    return hosts


def scan_ports(scanner, hosts, ports="1-1024", timing="T4"):
    """对发现的主机在指定端口上运行 SYN 扫描。"""
    results = {}
    target_str = " ".join(hosts) if isinstance(hosts, list) else hosts
    print(f"\n[*] 正在扫描 {len(hosts) if isinstance(hosts, list) else 1} 台主机的端口 {ports}...")
    scanner.scan(hosts=target_str, ports=ports, arguments=f"-sS -{timing} --min-rate 3000 --max-retries 2")
    for host in scanner.all_hosts():
        results[host] = []
        for proto in scanner[host].all_protocols():
            ports_list = sorted(scanner[host][proto].keys())
            for port in ports_list:
                port_info = scanner[host][proto][port]
                if port_info["state"] == "open":
                    results[host].append({
                        "port": port,
                        "protocol": proto,
                        "state": port_info["state"],
                        "service": port_info.get("name", "unknown"),
                        "version": port_info.get("version", ""),
                        "product": port_info.get("product", ""),
                    })
                    print(f"  [+] {host}:{port}/{proto} - {port_info.get('name', '?')} "
                          f"{port_info.get('product', '')} {port_info.get('version', '')}")
    return results


def service_version_scan(scanner, host, open_ports):
    """对开放端口运行激进的服务版本检测。"""
    port_str = ",".join(str(p["port"]) for p in open_ports)
    print(f"\n[*] 正在对 {host} 的端口 {port_str} 进行服务版本检测...")
    scanner.scan(hosts=host, ports=port_str, arguments="-sV --version-intensity 5 -sC -O --osscan-guess")
    info = {"os_matches": [], "services": []}
    if host in scanner.all_hosts():
        if "osmatch" in scanner[host]:
            for os_match in scanner[host]["osmatch"][:3]:
                info["os_matches"].append({"name": os_match["name"], "accuracy": os_match["accuracy"]})
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                svc = scanner[host][proto][port]
                info["services"].append({
                    "port": port, "protocol": proto, "service": svc.get("name", ""),
                    "product": svc.get("product", ""), "version": svc.get("version", ""),
                    "extrainfo": svc.get("extrainfo", ""),
                })
    return info


def vuln_scan(scanner, host, open_ports):
    """对开放端口运行 NSE 漏洞脚本。"""
    port_str = ",".join(str(p["port"]) for p in open_ports)
    print(f"\n[*] 正在对 {host} 运行漏洞脚本...")
    scanner.scan(hosts=host, ports=port_str, arguments="--script vuln")
    vulns = []
    if host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto]:
                svc = scanner[host][proto][port]
                if "script" in svc:
                    for script_name, output in svc["script"].items():
                        if "VULNERABLE" in str(output).upper() or "CVE-" in str(output).upper():
                            vulns.append({"host": host, "port": port, "script": script_name, "output": output[:500]})
                            print(f"  [!] 漏洞 {host}:{port} - {script_name}")
    return vulns


def generate_report(discovery, port_results, version_info, vulnerabilities, output_dir):
    """根据扫描结果生成 JSON 和 CSV 报告。"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report = {
        "scan_date": datetime.now().isoformat(),
        "hosts_discovered": len(discovery),
        "hosts": discovery,
        "port_scan_results": port_results,
        "version_info": version_info,
        "vulnerabilities": vulnerabilities,
    }
    json_path = os.path.join(output_dir, f"scan_report_{timestamp}.json")
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n[*] JSON 报告已保存至 {json_path}")

    csv_path = os.path.join(output_dir, f"open_ports_{timestamp}.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["主机", "端口", "协议", "服务", "产品", "版本"])
        for host, ports in port_results.items():
            for p in ports:
                writer.writerow([host, p["port"], p["protocol"], p["service"], p["product"], p["version"]])
    print(f"[*] CSV 报告已保存至 {csv_path}")
    return json_path, csv_path


def main():
    parser = argparse.ArgumentParser(description="Nmap 高级网络扫描 Agent")
    parser.add_argument("target", help="目标 IP、CIDR 范围或主机名")
    parser.add_argument("-p", "--ports", default="1-1024", help="要扫描的端口范围（默认：1-1024）")
    parser.add_argument("-t", "--timing", default="T4", choices=["T0", "T1", "T2", "T3", "T4", "T5"])
    parser.add_argument("--vuln", action="store_true", help="运行 NSE 漏洞脚本")
    parser.add_argument("--version-scan", action="store_true", help="运行服务版本检测")
    parser.add_argument("-o", "--output", default=".", help="报告输出目录")
    args = parser.parse_args()

    os.makedirs(args.output, exist_ok=True)
    scanner = nmap.PortScanner()
    print(f"[*] Nmap 版本：{scanner.nmap_version()}")
    print(f"[*] 目标：{args.target} | 端口：{args.ports} | 时序：{args.timing}")

    hosts = discover_hosts(scanner, args.target, args.timing)
    if not hosts:
        print("[-] 未发现在线主机，退出。")
        sys.exit(0)

    port_results = scan_ports(scanner, hosts, args.ports, args.timing)
    version_info, vulnerabilities = {}, []

    for host, open_ports in port_results.items():
        if not open_ports:
            continue
        if args.version_scan:
            version_info[host] = service_version_scan(scanner, host, open_ports)
        if args.vuln:
            vulnerabilities.extend(vuln_scan(scanner, host, open_ports))

    generate_report(hosts, port_results, version_info, vulnerabilities, args.output)
    total_open = sum(len(p) for p in port_results.values())
    print(f"\n[*] 扫描完成：{len(hosts)} 台主机，{total_open} 个开放端口，发现 {len(vulnerabilities)} 个漏洞")


if __name__ == "__main__":
    main()

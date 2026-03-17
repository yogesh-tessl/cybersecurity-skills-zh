#!/usr/bin/env python3
# 仅适用于授权渗透测试和实验室环境
"""网络渗透测试代理 — 自动化主机发现、端口扫描和漏洞评估。"""

import json
import logging
import argparse
from datetime import datetime

import nmap

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def host_discovery(target_network):
    """使用 ARP ping 和 ICMP 发现网络上的活跃主机。"""
    scanner = nmap.PortScanner()
    scanner.scan(hosts=target_network, arguments="-sn -PE -PA21,22,80,443")
    hosts = []
    for host in scanner.all_hosts():
        if scanner[host].state() == "up":
            hosts.append({
                "ip": host,
                "hostname": scanner[host].hostname(),
                "state": scanner[host].state(),
            })
    logger.info("主机发现：在 %s 上发现 %d 个活跃主机", target_network, len(hosts))
    return hosts


def port_scan(target, ports="1-10000", scan_type="-sS"):
    """执行带服务版本检测的 TCP SYN 扫描。"""
    scanner = nmap.PortScanner()
    scanner.scan(hosts=target, ports=ports, arguments=f"{scan_type} -sV -O --script=banner")
    results = []
    for host in scanner.all_hosts():
        host_info = {
            "ip": host,
            "hostname": scanner[host].hostname(),
            "os_match": [],
            "services": [],
        }
        if "osmatch" in scanner[host]:
            host_info["os_match"] = [
                {"name": m["name"], "accuracy": m["accuracy"]}
                for m in scanner[host]["osmatch"][:3]
            ]
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto]:
                svc = scanner[host][proto][port]
                host_info["services"].append({
                    "port": port,
                    "protocol": proto,
                    "state": svc["state"],
                    "service": svc.get("name", ""),
                    "version": svc.get("version", ""),
                    "product": svc.get("product", ""),
                    "extrainfo": svc.get("extrainfo", ""),
                })
        results.append(host_info)
    logger.info("端口扫描：%d 个主机，共 %d 个服务",
                len(results), sum(len(h["services"]) for h in results))
    return results


def vulnerability_scan(target, ports="1-1024"):
    """对目标运行 Nmap 漏洞脚本。"""
    scanner = nmap.PortScanner()
    scanner.scan(
        hosts=target, ports=ports,
        arguments="-sV --script=vulners,vulscan/vulscan.nse --script-args vulscan/vulscan.db=cve.csv"
    )
    vulns = []
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto]:
                svc = scanner[host][proto][port]
                scripts = svc.get("script", {})
                if scripts:
                    vulns.append({
                        "host": host,
                        "port": port,
                        "service": svc.get("name", ""),
                        "version": svc.get("version", ""),
                        "scripts": scripts,
                    })
    logger.info("漏洞扫描：%d 个服务有脚本输出", len(vulns))
    return vulns


def smb_enumeration(target):
    """通过 Nmap 脚本枚举 SMB 共享和用户。"""
    scanner = nmap.PortScanner()
    scanner.scan(
        hosts=target, ports="139,445",
        arguments="--script=smb-enum-shares,smb-enum-users,smb-os-discovery"
    )
    results = {}
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in [139, 445]:
                if port in scanner[host][proto]:
                    scripts = scanner[host][proto][port].get("script", {})
                    results[host] = scripts
    logger.info("SMB 枚举：%d 个主机响应", len(results))
    return results


def ssl_audit(target, port=443):
    """使用 Nmap ssl-enum-ciphers 审计 SSL/TLS 配置。"""
    scanner = nmap.PortScanner()
    scanner.scan(
        hosts=target, ports=str(port),
        arguments="--script=ssl-enum-ciphers,ssl-cert"
    )
    results = {}
    for host in scanner.all_hosts():
        if port in scanner[host].get("tcp", {}):
            results[host] = scanner[host]["tcp"][port].get("script", {})
    return results


def dns_enumeration(domain):
    """通过 Nmap dns-brute 执行 DNS 枚举。"""
    scanner = nmap.PortScanner()
    scanner.scan(hosts=domain, arguments="--script=dns-brute")
    return scanner.get_nmap_last_output()


def classify_findings(scan_results, vuln_results):
    """按严重程度对所有发现结果进行分类和排序。"""
    findings = []
    for vuln in vuln_results:
        severity = "Medium"
        scripts = vuln.get("scripts", {})
        script_text = json.dumps(scripts).lower()
        if "critical" in script_text or "cve-2" in script_text:
            severity = "Critical"
        elif "high" in script_text:
            severity = "High"
        findings.append({
            "host": vuln["host"],
            "port": vuln["port"],
            "service": vuln["service"],
            "severity": severity,
            "details": scripts,
        })
    findings.sort(key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(x["severity"], 4))
    return findings


def generate_report(hosts, scan_results, vuln_findings, smb_results):
    """生成网络渗透测试报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "scope": f"已发现 {len(hosts)} 个活跃主机",
        "hosts": hosts,
        "services": scan_results,
        "vulnerabilities": vuln_findings,
        "smb_enumeration": smb_results,
        "summary": {
            "critical": len([f for f in vuln_findings if f["severity"] == "Critical"]),
            "high": len([f for f in vuln_findings if f["severity"] == "High"]),
            "medium": len([f for f in vuln_findings if f["severity"] == "Medium"]),
        },
    }
    print(f"网络渗透测试报告：{len(hosts)} 个主机，{len(vuln_findings)} 个漏洞")
    return report


def main():
    parser = argparse.ArgumentParser(description="网络渗透测试代理")
    parser.add_argument("--target", required=True, help="目标主机/网络 CIDR")
    parser.add_argument("--ports", default="1-10000", help="扫描端口范围")
    parser.add_argument("--discovery-only", action="store_true", help="仅执行主机发现")
    parser.add_argument("--output", default="network_pentest_report.json")
    args = parser.parse_args()

    hosts = host_discovery(args.target)

    if args.discovery_only:
        with open(args.output, "w") as f:
            json.dump({"hosts": hosts}, f, indent=2)
        return

    scan_results = []
    vuln_results = []
    smb_results = {}

    for host in hosts:
        ip = host["ip"]
        scan = port_scan(ip, args.ports)
        scan_results.extend(scan)
        vulns = vulnerability_scan(ip)
        vuln_results.extend(vulns)
        smb = smb_enumeration(ip)
        smb_results.update(smb)

    findings = classify_findings(scan_results, vuln_results)
    report = generate_report(hosts, scan_results, findings, smb_results)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()

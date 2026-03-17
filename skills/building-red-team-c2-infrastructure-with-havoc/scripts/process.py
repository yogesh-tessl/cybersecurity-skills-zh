#!/usr/bin/env python3
"""
Havoc C2 基础设施健康监控

监控 Havoc C2 基础设施组件（团队服务器、重定向器、监听器），
并为红队行动生成运营状态报告。
"""

import json
import socket
import ssl
import os
import hashlib
import subprocess
import time
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError


@dataclass
class InfraComponent:
    """表示一个基础设施组件。"""
    name: str
    host: str
    port: int
    component_type: str  # teamserver（团队服务器）, redirector（重定向器）, listener（监听器）, dns
    protocol: str = "tcp"
    expected_response: str = ""
    ssl_enabled: bool = False


@dataclass
class HealthCheck:
    """健康检查的结果。"""
    component: str
    host: str
    port: int
    status: str  # up（正常）, down（宕机）, degraded（降级）
    latency_ms: float = 0.0
    ssl_valid: bool = False
    ssl_expiry: str = ""
    details: str = ""
    timestamp: str = ""


class HavocInfraMonitor:
    """监控 Havoc C2 基础设施的健康状态和 OPSEC 状况。"""

    def __init__(self, config_path: Optional[str] = None):
        self.components: list[InfraComponent] = []
        self.check_results: list[HealthCheck] = []
        self.alerts: list[str] = []

        if config_path and os.path.exists(config_path):
            self._load_config(config_path)

    def _load_config(self, config_path: str) -> None:
        """从 JSON 加载基础设施配置。"""
        with open(config_path) as f:
            config = json.load(f)
        for comp in config.get("components", []):
            self.components.append(InfraComponent(**comp))

    def add_component(self, component: InfraComponent) -> None:
        """添加要监控的基础设施组件。"""
        self.components.append(component)

    def check_tcp_port(self, host: str, port: int, timeout: float = 5.0) -> tuple[bool, float]:
        """检查 TCP 端口是否开放并测量延迟。"""
        start = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            latency = (time.time() - start) * 1000
            sock.close()
            return result == 0, latency
        except (socket.error, socket.timeout):
            return False, 0.0

    def check_ssl_certificate(self, host: str, port: int = 443) -> dict:
        """检查 SSL 证书的有效性和过期时间。"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter", "")
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))

                    # 解析过期时间
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_remaining = (expiry - datetime.utcnow()).days

                    return {
                        "valid": True,
                        "expiry": not_after,
                        "days_remaining": days_remaining,
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_cn": issuer.get("commonName", ""),
                        "self_signed": subject.get("commonName") == issuer.get("commonName"),
                    }
        except ssl.SSLCertVerificationError as e:
            return {"valid": False, "error": str(e), "self_signed": True}
        except Exception as e:
            return {"valid": False, "error": str(e)}

    def check_http_response(self, host: str, port: int, path: str = "/",
                            ssl_enabled: bool = True, expected_status: int = 200) -> dict:
        """检查 HTTP/HTTPS 端点响应。"""
        scheme = "https" if ssl_enabled else "http"
        url = f"{scheme}://{host}:{port}{path}"
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            req = Request(url, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })
            start = time.time()
            resp = urlopen(req, timeout=10, context=context)
            latency = (time.time() - start) * 1000
            return {
                "status_code": resp.getcode(),
                "latency_ms": latency,
                "headers": dict(resp.headers),
                "reachable": True,
            }
        except HTTPError as e:
            return {"status_code": e.code, "reachable": True, "error": str(e)}
        except URLError as e:
            return {"reachable": False, "error": str(e)}

    def check_dns_resolution(self, domain: str) -> dict:
        """验证 C2 域名的 DNS 解析。"""
        try:
            results = socket.getaddrinfo(domain, None)
            ips = list(set(r[4][0] for r in results))
            return {"resolved": True, "ips": ips}
        except socket.gaierror as e:
            return {"resolved": False, "error": str(e)}

    def run_all_checks(self) -> list[HealthCheck]:
        """对所有已配置的组件运行健康检查。"""
        self.check_results = []
        self.alerts = []

        for comp in self.components:
            print(f"[*] 正在检查 {comp.name} ({comp.host}:{comp.port})...")

            # TCP 端口检查
            is_up, latency = self.check_tcp_port(comp.host, comp.port)

            check = HealthCheck(
                component=comp.name,
                host=comp.host,
                port=comp.port,
                status="up" if is_up else "down",
                latency_ms=latency,
                timestamp=datetime.utcnow().isoformat(),
            )

            if not is_up:
                self.alerts.append(f"严重: {comp.name} ({comp.host}:{comp.port}) 已宕机")
                check.details = "TCP 连接失败"
                self.check_results.append(check)
                continue

            # 对 HTTPS 组件进行 SSL 检查
            if comp.ssl_enabled:
                ssl_info = self.check_ssl_certificate(comp.host, comp.port)
                check.ssl_valid = ssl_info.get("valid", False)
                check.ssl_expiry = ssl_info.get("expiry", "")

                if ssl_info.get("self_signed", False):
                    self.alerts.append(
                        f"OPSEC 警告: {comp.name} 使用了自签名证书！"
                    )
                if ssl_info.get("days_remaining", 999) < 7:
                    self.alerts.append(
                        f"警告: {comp.name} SSL 将在 "
                        f"{ssl_info['days_remaining']} 天后过期"
                    )

            # 对 Web 组件进行 HTTP 响应检查
            if comp.component_type in ("redirector", "listener"):
                http_info = self.check_http_response(
                    comp.host, comp.port, ssl_enabled=comp.ssl_enabled
                )
                if http_info.get("reachable"):
                    server_header = http_info.get("headers", {}).get("Server", "")
                    if "Havoc" in server_header:
                        self.alerts.append(
                            f"OPSEC 严重: {comp.name} 在 Server 头部泄露了 Havoc 信息！"
                        )
                    check.details = f"HTTP {http_info.get('status_code', 'N/A')}"

            # 延迟检查
            if latency > 1000:
                self.alerts.append(
                    f"警告: {comp.name} 延迟过高: {latency:.0f}ms"
                )
                check.status = "degraded"

            self.check_results.append(check)

        return self.check_results

    def check_domain_opsec(self, domain: str) -> dict:
        """检查域名的 OPSEC 状态。"""
        results = {
            "domain": domain,
            "dns_resolves": False,
            "checks": [],
        }

        # DNS 解析
        dns = self.check_dns_resolution(domain)
        results["dns_resolves"] = dns.get("resolved", False)
        results["resolved_ips"] = dns.get("ips", [])

        # 检查域名是否注册时间太短（基于 WHOIS 的启发式）
        results["checks"].append({
            "check": "DNS 解析",
            "status": "PASS" if dns.get("resolved") else "FAIL",
        })

        # SSL 证书检查
        ssl_info = self.check_ssl_certificate(domain)
        results["checks"].append({
            "check": "有效的 SSL 证书",
            "status": "PASS" if ssl_info.get("valid") else "FAIL",
            "details": ssl_info,
        })

        if ssl_info.get("self_signed"):
            results["checks"].append({
                "check": "非自签名",
                "status": "FAIL",
                "details": "自签名证书是 OPSEC 失败",
            })

        return results

    def generate_status_report(self) -> str:
        """生成基础设施状态报告。"""
        lines = []
        lines.append("=" * 60)
        lines.append("HAVOC C2 基础设施状态报告")
        lines.append(f"生成时间: {datetime.utcnow().isoformat()}")
        lines.append("=" * 60)

        # 组件状态
        lines.append("\n组件状态:")
        lines.append("-" * 60)
        for check in self.check_results:
            status_icon = {
                "up": "[+]",
                "down": "[!]",
                "degraded": "[~]",
            }.get(check.status, "[?]")
            lines.append(
                f"  {status_icon} {check.component:<25} "
                f"{check.status.upper():<10} "
                f"{check.latency_ms:.0f}ms"
            )
            if check.ssl_valid:
                lines.append(f"      SSL: 有效（过期时间 {check.ssl_expiry}）")
            if check.details:
                lines.append(f"      详情: {check.details}")

        # 告警
        if self.alerts:
            lines.append("\n告警:")
            lines.append("-" * 60)
            for alert in self.alerts:
                lines.append(f"  {alert}")

        # 汇总
        total = len(self.check_results)
        up = sum(1 for c in self.check_results if c.status == "up")
        down = sum(1 for c in self.check_results if c.status == "down")
        degraded = sum(1 for c in self.check_results if c.status == "degraded")

        lines.append(f"\n汇总: {up}/{total} 正常 | {degraded} 降级 | {down} 宕机")

        if down > 0:
            lines.append("状态: 基础设施已降级 - 需立即处理")
        elif self.alerts:
            lines.append("状态: 运营中但有警告")
        else:
            lines.append("状态: 完全正常运营")

        return "\n".join(lines)

    def export_json(self, output_path: str) -> None:
        """将结果导出为 JSON。"""
        data = {
            "timestamp": datetime.utcnow().isoformat(),
            "components": [asdict(c) for c in self.check_results],
            "alerts": self.alerts,
        }
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[+] 结果已导出至 {output_path}")


def main():
    """演示基础设施监控功能。"""
    monitor = HavocInfraMonitor()

    # 配置基础设施组件
    monitor.add_component(InfraComponent(
        name="Havoc 团队服务器",
        host="127.0.0.1",
        port=40056,
        component_type="teamserver",
        protocol="tcp",
    ))

    monitor.add_component(InfraComponent(
        name="HTTPS 重定向器",
        host="127.0.0.1",
        port=443,
        component_type="redirector",
        ssl_enabled=True,
    ))

    monitor.add_component(InfraComponent(
        name="HTTPS 监听器",
        host="127.0.0.1",
        port=443,
        component_type="listener",
        ssl_enabled=True,
    ))

    # 运行健康检查
    print("[*] 正在运行基础设施健康检查...\n")
    monitor.run_all_checks()

    # 生成报告
    report = monitor.generate_status_report()
    print(report)

    # 导出结果
    monitor.export_json("havoc_infra_status.json")


if __name__ == "__main__":
    main()

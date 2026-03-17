#!/usr/bin/env python3
"""软件定义边界（SDP）部署审计代理。"""

import json
import sys
import argparse
import socket
import ssl
from datetime import datetime

try:
    import requests
except ImportError:
    print("安装依赖：pip install requests")
    sys.exit(1)


def check_spa_port(host, port, timeout=5):
    """检查端口是否响应标准 TCP 连接（在 SDP 中应为暗端口）。"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return {"host": host, "port": port, "open": result == 0}
    except socket.error as e:
        return {"host": host, "port": port, "open": False, "error": str(e)}


def audit_dark_ports(host, ports):
    """验证 SDP 端口对未授权扫描器不可见。"""
    results = []
    for port in ports:
        scan = check_spa_port(host, port)
        if scan.get("open"):
            scan["finding"] = "端口在无 SPA 情况下可见 — SDP 未执行"
            scan["severity"] = "HIGH"
        else:
            scan["finding"] = "端口为暗端口 — SDP 已执行"
            scan["severity"] = "INFO"
        results.append(scan)
    return results


def check_tls_mutual_auth(host, port, client_cert=None, client_key=None):
    """验证 SDP 控制器上的双向 TLS 认证。"""
    result = {"host": host, "port": port}
    try:
        ctx = ssl.create_default_context()
        if client_cert and client_key:
            ctx.load_cert_chain(client_cert, client_key)
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(10)
            s.connect((host, port))
            cert = s.getpeercert()
            result["tls_version"] = s.version()
            result["cipher"] = s.cipher()[0]
            result["server_cn"] = dict(x[0] for x in cert.get("subject", ()))
            result["mtls_enforced"] = client_cert is not None
    except ssl.SSLError as e:
        result["error"] = str(e)
        if "CERTIFICATE_REQUIRED" in str(e):
            result["mtls_enforced"] = True
            result["finding"] = "服务器要求客户端证书 — mTLS 已执行"
    except Exception as e:
        result["error"] = str(e)
    return result


class SDPControllerClient:
    """SDP 控制器 REST API 客户端（如 Appgate SDP）。"""

    def __init__(self, controller_url, username, password):
        self.base_url = controller_url.rstrip("/")
        self.session = requests.Session()
        self._authenticate(username, password)

    def _authenticate(self, username, password):
        resp = self.session.post(f"{self.base_url}/admin/login", json={
            "providerName": "local",
            "username": username,
            "password": password,
        }, timeout=15, verify=True)
        resp.raise_for_status()
        token = resp.json().get("token", "")
        self.session.headers.update({"Authorization": f"Bearer {token}"})

    def list_sites(self):
        resp = self.session.get(f"{self.base_url}/admin/sites", timeout=15)
        resp.raise_for_status()
        return resp.json().get("data", [])

    def list_policies(self):
        resp = self.session.get(f"{self.base_url}/admin/policies", timeout=15)
        resp.raise_for_status()
        return resp.json().get("data", [])

    def list_entitlements(self):
        resp = self.session.get(f"{self.base_url}/admin/entitlements", timeout=15)
        resp.raise_for_status()
        return resp.json().get("data", [])

    def list_appliances(self):
        resp = self.session.get(f"{self.base_url}/admin/appliances", timeout=15)
        resp.raise_for_status()
        return resp.json().get("data", [])


def run_audit(args):
    """执行 SDP 部署审计。"""
    print(f"\n{'='*60}")
    print(f"  软件定义边界审计")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    report = {}

    if args.scan_host:
        ports = [int(p) for p in args.ports.split(",")] if args.ports else [22, 443, 8443, 3389]
        dark_results = audit_dark_ports(args.scan_host, ports)
        report["dark_port_scan"] = dark_results
        print(f"--- 暗端口扫描（{args.scan_host}）---")
        for r in dark_results:
            status = "开放" if r["open"] else "暗端口"
            print(f"  端口 {r['port']}: {status} — {r['finding']}")

    if args.mtls_host:
        mtls = check_tls_mutual_auth(args.mtls_host, args.mtls_port or 443,
                                      args.client_cert, args.client_key)
        report["mtls_check"] = mtls
        print(f"\n--- 双向 TLS 检查 ---")
        print(f"  主机：{mtls['host']}:{mtls['port']}")
        print(f"  mTLS 已执行：{mtls.get('mtls_enforced', '未知')}")
        if mtls.get("tls_version"):
            print(f"  TLS 版本：{mtls['tls_version']}")

    if args.controller_url and args.username and args.password:
        client = SDPControllerClient(args.controller_url, args.username, args.password)
        appliances = client.list_appliances()
        report["appliances"] = len(appliances)
        print(f"\n--- SDP 设备（共 {len(appliances)} 个）---")
        for a in appliances[:10]:
            print(f"  {a.get('name', '')}：{a.get('function', '')}（{a.get('state', '')}）")

        entitlements = client.list_entitlements()
        report["entitlements"] = len(entitlements)
        print(f"\n--- 授权（共 {len(entitlements)} 个）---")
        for e in entitlements[:10]:
            print(f"  {e.get('name', '')}：{e.get('site', '')} -> {e.get('actions', [])}")

    return report


def main():
    parser = argparse.ArgumentParser(description="SDP 部署审计")
    parser.add_argument("--scan-host", help="要扫描暗端口的主机")
    parser.add_argument("--ports", help="要扫描的端口，逗号分隔（默认：22,443,8443,3389）")
    parser.add_argument("--mtls-host", help="要检查双向 TLS 的主机")
    parser.add_argument("--mtls-port", type=int, default=443, help="mTLS 端口")
    parser.add_argument("--client-cert", help="用于 mTLS 测试的客户端证书")
    parser.add_argument("--client-key", help="用于 mTLS 测试的客户端密钥")
    parser.add_argument("--controller-url", help="SDP 控制器 URL（Appgate）")
    parser.add_argument("--username", help="控制器管理员用户名")
    parser.add_argument("--password", help="控制器管理员密码")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

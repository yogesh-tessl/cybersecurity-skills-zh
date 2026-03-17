#!/usr/bin/env python3
"""
欺骗技术部署代理
部署和管理蜜罐（Honeypot）、诱饵令牌（Honeytoken）和诱饵文件（Canary File），
以极低误报率检测横向移动（Lateral Movement）和凭据滥用（Credential Abuse）行为。
"""

import hashlib
import json
import os
import secrets
import socket
import sys
import threading
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler


def generate_honeytoken_credentials(count: int = 5) -> list[dict]:
    """生成用于在 AD 和数据库中部署的虚假凭据诱饵令牌。"""
    honeytokens = []
    templates = [
        ("svc_backup_admin", "服务账户 - 备份系统"),
        ("admin_legacy", "旧版管理员账户"),
        ("db_migration_user", "数据库迁移服务账户"),
        ("api_service_prod", "生产 API 服务账户"),
        ("deploy_automation", "CI/CD 部署服务账户"),
    ]

    for i in range(min(count, len(templates))):
        username, description = templates[i]
        token_id = secrets.token_hex(4)
        honeytokens.append({
            "token_id": f"HT-{token_id}",
            "type": "credential",
            "username": f"{username}_{token_id[:4]}",
            "password": secrets.token_urlsafe(24),
            "description": description,
            "deployment_location": "Active Directory / LSASS 内存",
            "alert_on": "任何认证尝试",
            "created": datetime.now(timezone.utc).isoformat(),
        })

    return honeytokens


def generate_canary_files(output_dir: str, count: int = 5) -> list[dict]:
    """生成被访问时触发告警的诱饵文件。"""
    canary_templates = [
        ("passwords.xlsx", "虚假密码表格"),
        ("salary_data_2024.csv", "虚假薪资数据"),
        ("aws_credentials.txt", "虚假 AWS 访问密钥"),
        ("vpn_config_backup.ovpn", "虚假 VPN 配置"),
        ("database_backup_prod.sql", "虚假数据库备份"),
    ]

    canary_files = []
    os.makedirs(output_dir, exist_ok=True)

    for i in range(min(count, len(canary_templates))):
        filename, description = canary_templates[i]
        filepath = os.path.join(output_dir, filename)
        token_id = secrets.token_hex(4)

        content = f"# CANARY FILE - Token: {token_id}\n"
        content += f"# 此文件为诱饵文件，任何访问均会触发安全告警。\n"
        content += f"# 描述：{description}\n"
        content += f"# 生成时间：{datetime.now(timezone.utc).isoformat()}\n\n"

        if "credentials" in filename or "password" in filename:
            content += "admin:P@ssw0rd_fake_canary_2024\n"
            content += "root:SuperSecret_fake_canary!\n"
        elif "aws" in filename:
            content += f"[default]\naws_access_key_id = AKIA{secrets.token_hex(8).upper()}\n"
            content += f"aws_secret_access_key = {secrets.token_hex(20)}\n"

        with open(filepath, "w") as f:
            f.write(content)

        canary_files.append({
            "token_id": f"CF-{token_id}",
            "type": "canary_file",
            "filename": filename,
            "filepath": filepath,
            "description": description,
            "sha256": hashlib.sha256(content.encode()).hexdigest(),
            "alert_on": "文件打开/读取访问",
            "created": datetime.now(timezone.utc).isoformat(),
        })

    return canary_files


def generate_dns_canary_tokens(domain: str, count: int = 3) -> list[dict]:
    """生成 DNS 解析时触发告警的 DNS 诱饵令牌。"""
    tokens = []
    for i in range(count):
        token_id = secrets.token_hex(8)
        hostname = f"{token_id}.{domain}"
        tokens.append({
            "token_id": f"DNS-{token_id[:8]}",
            "type": "dns_canary",
            "hostname": hostname,
            "usage": f"嵌入配置文件、文档或网络共享中",
            "alert_on": "主机名的 DNS 解析",
            "created": datetime.now(timezone.utc).isoformat(),
        })

    return tokens


class HoneypotHTTPHandler(BaseHTTPRequestHandler):
    """记录所有请求的简单 HTTP 蜜罐处理程序。"""

    alerts = []

    def do_GET(self):
        alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "method": "GET",
            "path": self.path,
            "headers": dict(self.headers),
            "severity": "HIGH",
        }
        HoneypotHTTPHandler.alerts.append(alert)
        print(f"[告警] 蜜罐被触发：{alert['source_ip']} -> GET {self.path}")
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Restricted Area"')
        self.end_headers()
        self.wfile.write(b"Authentication Required")

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8", errors="ignore")

        alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "method": "POST",
            "path": self.path,
            "body_preview": body[:200],
            "severity": "CRITICAL",
        }
        HoneypotHTTPHandler.alerts.append(alert)
        print(f"[告警] 蜜罐捕获到凭据提交：{alert['source_ip']}")
        self.send_response(403)
        self.end_headers()
        self.wfile.write(b"Access Denied")

    def log_message(self, format, *args):
        pass


def start_http_honeypot(host: str = "0.0.0.0", port: int = 8888) -> HTTPServer:
    """在后台线程中启动 HTTP 蜜罐服务器。"""
    server = HTTPServer((host, port), HoneypotHTTPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"[*] HTTP 蜜罐正在监听 {host}:{port}")
    return server


def generate_deployment_report(
    credentials: list, canary_files: list, dns_tokens: list
) -> str:
    """生成欺骗技术部署报告。"""
    total = len(credentials) + len(canary_files) + len(dns_tokens)
    lines = [
        "欺骗技术部署报告",
        "=" * 50,
        f"日期：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"已部署诱饵总数：{total}",
        "",
        f"诱饵令牌凭据（{len(credentials)} 个）：",
    ]
    for cred in credentials:
        lines.append(f"  [{cred['token_id']}] {cred['username']} - {cred['description']}")

    lines.append(f"\n诱饵文件（{len(canary_files)} 个）：")
    for cf in canary_files:
        lines.append(f"  [{cf['token_id']}] {cf['filename']} - {cf['description']}")

    lines.append(f"\nDNS 诱饵令牌（{len(dns_tokens)} 个）：")
    for dns in dns_tokens:
        lines.append(f"  [{dns['token_id']}] {dns['hostname']}")

    return "\n".join(lines)


if __name__ == "__main__":
    output_dir = sys.argv[1] if len(sys.argv) > 1 else "canary_files"
    dns_domain = sys.argv[2] if len(sys.argv) > 2 else "canary.example.com"

    print("[*] 正在部署欺骗技术...")

    credentials = generate_honeytoken_credentials(5)
    canary_files = generate_canary_files(output_dir, 5)
    dns_tokens = generate_dns_canary_tokens(dns_domain, 3)

    report = generate_deployment_report(credentials, canary_files, dns_tokens)
    print(report)

    inventory = {
        "credentials": credentials,
        "canary_files": canary_files,
        "dns_tokens": dns_tokens,
    }
    output = f"deception_inventory_{datetime.now(timezone.utc).strftime('%Y%m%d')}.json"
    with open(output, "w") as f:
        json.dump(inventory, f, indent=2, ensure_ascii=False)
    print(f"\n[*] 部署清单已保存到 {output}")

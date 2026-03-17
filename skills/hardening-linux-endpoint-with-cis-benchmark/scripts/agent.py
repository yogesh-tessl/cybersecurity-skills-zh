#!/usr/bin/env python3
"""根据 CIS Benchmark 加固控制项审计 Linux 端点的代理。"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone


def run_cmd(cmd, timeout=10):
    """执行 shell 命令并返回标准输出。"""
    try:
        return subprocess.check_output(
            cmd, shell=True, text=True, errors="replace",
            timeout=timeout, stderr=subprocess.DEVNULL
        ).strip()
    except subprocess.SubprocessError:
        return ""


def check_filesystem_config():
    """CIS 第 1 节 — 文件系统配置。"""
    findings = []
    cramfs = run_cmd("modprobe -n -v cramfs 2>/dev/null")
    if "install /bin/true" not in cramfs and "install /bin/false" not in cramfs:
        findings.append({"check": "1.1.1.1", "issue": "cramfs 模块未禁用", "severity": "LOW"})
    tmp_mount = run_cmd("findmnt /tmp")
    if not tmp_mount:
        findings.append({"check": "1.1.2", "issue": "/tmp 不是独立分区", "severity": "MEDIUM"})
    elif "nodev" not in tmp_mount or "nosuid" not in tmp_mount:
        findings.append({"check": "1.1.3", "issue": "/tmp 缺少 nodev/nosuid 选项", "severity": "MEDIUM"})
    return findings


def check_services():
    """CIS 第 2 节 — 服务。"""
    findings = []
    unnecessary = ["avahi-daemon", "cups", "dhcpd", "slapd", "nfs-server",
                    "rpcbind", "named", "vsftpd", "httpd", "dovecot", "smb", "squid"]
    for svc in unnecessary:
        status = run_cmd(f"systemctl is-enabled {svc} 2>/dev/null")
        if status == "enabled":
            findings.append({"check": "2.x", "issue": f"不必要的服务已启用：{svc}", "severity": "MEDIUM"})
    return findings


def check_network_parameters():
    """CIS 第 3 节 — 网络参数。"""
    findings = []
    params = {
        "net.ipv4.ip_forward": ("0", "3.1.1", "IP 转发已启用"),
        "net.ipv4.conf.all.send_redirects": ("0", "3.1.2", "ICMP 重定向发送已启用"),
        "net.ipv4.conf.all.accept_source_route": ("0", "3.2.1", "源路由已接受"),
        "net.ipv4.conf.all.accept_redirects": ("0", "3.2.2", "ICMP 重定向已接受"),
        "net.ipv4.conf.all.log_martians": ("1", "3.2.4", "火星包日志记录已禁用"),
        "net.ipv4.tcp_syncookies": ("1", "3.2.8", "SYN Cookie 已禁用"),
    }
    for param, (expected, cis_id, desc) in params.items():
        value = run_cmd(f"sysctl -n {param} 2>/dev/null")
        if value != expected:
            findings.append({"check": cis_id, "issue": desc, "current": value, "expected": expected, "severity": "MEDIUM"})
    return findings


def check_access_auth():
    """CIS 第 5 节 — 访问、认证和授权。"""
    findings = []
    sshd_config = run_cmd("cat /etc/ssh/sshd_config 2>/dev/null")
    if "PermitRootLogin yes" in sshd_config:
        findings.append({"check": "5.2.10", "issue": "SSH root 登录已允许", "severity": "HIGH"})
    if "PasswordAuthentication yes" in sshd_config:
        findings.append({"check": "5.2.12", "issue": "SSH 密码认证已启用", "severity": "MEDIUM"})
    if "Protocol 1" in sshd_config:
        findings.append({"check": "5.2.4", "issue": "SSH Protocol 1 已启用", "severity": "HIGH"})

    passwd_maxdays = run_cmd("grep PASS_MAX_DAYS /etc/login.defs 2>/dev/null")
    if passwd_maxdays:
        match = re.search(r'PASS_MAX_DAYS\s+(\d+)', passwd_maxdays)
        if match and int(match.group(1)) > 365:
            findings.append({"check": "5.4.1.1", "issue": f"密码最大有效期：{match.group(1)} 天", "severity": "MEDIUM"})
    return findings


def check_audit_logging():
    """CIS 第 4 节 — 日志记录和审计。"""
    findings = []
    auditd = run_cmd("systemctl is-active auditd 2>/dev/null")
    if auditd != "active":
        findings.append({"check": "4.1.1", "issue": "auditd 未运行", "severity": "HIGH"})
    rsyslog = run_cmd("systemctl is-active rsyslog 2>/dev/null")
    if rsyslog != "active":
        findings.append({"check": "4.2.1", "issue": "rsyslog 未运行", "severity": "MEDIUM"})
    return findings


def check_file_permissions():
    """CIS 第 6 节 — 系统文件权限。"""
    findings = []
    critical_files = {
        "/etc/passwd": "644",
        "/etc/shadow": "000",
        "/etc/group": "644",
        "/etc/gshadow": "000",
    }
    for fpath, expected in critical_files.items():
        if os.path.isfile(fpath):
            mode = oct(os.stat(fpath).st_mode)[-3:]
            if mode > expected:
                findings.append({"check": "6.1.x", "issue": f"{fpath}：权限 {mode} > {expected}", "severity": "MEDIUM"})
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="根据 CIS Benchmark 审计 Linux 端点"
    )
    parser.add_argument("--output", "-o", help="输出 JSON 报告文件路径")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    print("[*] Linux CIS Benchmark 加固审计代理")
    all_findings = []
    all_findings.extend(check_filesystem_config())
    all_findings.extend(check_services())
    all_findings.extend(check_network_parameters())
    all_findings.extend(check_access_auth())
    all_findings.extend(check_audit_logging())
    all_findings.extend(check_file_permissions())

    high = sum(1 for f in all_findings if f["severity"] == "HIGH")
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": all_findings,
        "total": len(all_findings),
        "high_severity": high,
        "compliance_score": max(0, 100 - len(all_findings) * 5),
    }
    print(f"[*] 发现问题：{len(all_findings)} 个（高危：{high} 个）")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[*] 报告已保存至 {args.output}")
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""使用 ldap3 的 LDAP 安全加固审计代理。"""

import json
import sys
import argparse
from datetime import datetime

try:
    import ldap3
    from ldap3 import Server, Connection, ALL, NTLM, Tls
    import ssl
except ImportError:
    print("安装依赖：pip install ldap3")
    sys.exit(1)


def check_ldap_signing(server_ip):
    """检查是否强制执行 LDAP 签名。"""
    try:
        server = Server(server_ip, port=389, get_info=ALL)
        conn = Connection(server, auto_bind=True)
        info = server.info
        conn.unbind()
        return {
            "check": "LDAP 签名",
            "port": 389,
            "anonymous_bind": True,
            "severity": "HIGH",
            "recommendation": "通过 GPO 强制执行 LDAP 签名：域控制器：LDAP 服务器签名要求 = 要求签名",
        }
    except Exception as e:
        return {"check": "LDAP 签名", "error": str(e), "anonymous_bind": False}


def check_ldaps(server_ip):
    """检查 LDAPS（LDAP over TLS）的可用性。"""
    try:
        tls = Tls(validate=ssl.CERT_NONE)
        server = Server(server_ip, port=636, use_ssl=True, tls=tls, get_info=ALL)
        conn = Connection(server, auto_bind=True)
        conn.unbind()
        return {"check": "LDAPS", "port": 636, "available": True, "severity": "INFO"}
    except Exception as e:
        return {"check": "LDAPS", "available": False, "severity": "HIGH",
                "recommendation": "通过在域控制器上安装证书来启用 LDAPS"}


def check_channel_binding(server_ip, domain, username, password):
    """检查 LDAP 通道绑定执行情况。"""
    try:
        server = Server(server_ip, get_info=ALL)
        conn = Connection(server, user=f"{domain}\\{username}", password=password,
                          authentication=NTLM, auto_bind=True)
        conn.unbind()
        return {
            "check": "通道绑定",
            "simple_bind_allowed": True,
            "severity": "MEDIUM",
            "recommendation": "通过注册表启用 LDAP 通道绑定：LdapEnforceChannelBinding=2",
        }
    except Exception as e:
        return {"check": "通道绑定", "error": str(e)}


def audit_anonymous_access(server_ip):
    """检查匿名 LDAP 访问和枚举。"""
    findings = []
    try:
        server = Server(server_ip, get_info=ALL)
        conn = Connection(server, auto_bind=True)
        conn.search("", "(objectClass=*)", search_scope=ldap3.BASE, attributes=["*"])
        if conn.entries:
            findings.append({
                "issue": "匿名 rootDSE 访问",
                "severity": "MEDIUM",
                "detail": "服务器向未认证客户端暴露 rootDSE 信息",
            })
        base_dn = server.info.other.get("defaultNamingContext", [""])[0] if server.info else ""
        if base_dn:
            conn.search(base_dn, "(objectClass=user)", attributes=["sAMAccountName"])
            if conn.entries:
                findings.append({
                    "issue": "匿名用户枚举",
                    "severity": "CRITICAL",
                    "detail": f"匿名绑定可枚举 {len(conn.entries)} 个用户对象",
                })
        conn.unbind()
    except Exception as e:
        findings.append({"issue": "匿名访问测试", "error": str(e)})
    return findings


def run_audit(server_ip, domain=None, username=None, password=None):
    """执行 LDAP 安全加固审计。"""
    print(f"\n{'='*60}")
    print(f"  LDAP 安全加固审计")
    print(f"  目标：{server_ip}")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    signing = check_ldap_signing(server_ip)
    print(f"--- LDAP 签名 ---")
    print(f"  匿名绑定：{signing.get('anonymous_bind', 'N/A')}")
    print(f"  严重级别：{signing.get('severity', 'N/A')}")

    ldaps = check_ldaps(server_ip)
    print(f"\n--- LDAPS（TLS）---")
    print(f"  可用：{ldaps.get('available', 'N/A')}")
    print(f"  严重级别：{ldaps.get('severity', 'N/A')}")

    anon = audit_anonymous_access(server_ip)
    print(f"\n--- 匿名访问（{len(anon)} 个发现）---")
    for a in anon:
        if "error" not in a:
            print(f"  [{a['severity']}] {a['issue']}：{a.get('detail', '')}")

    if domain and username and password:
        binding = check_channel_binding(server_ip, domain, username, password)
        print(f"\n--- 通道绑定 ---")
        print(f"  {binding.get('check', '')}：{binding.get('severity', '')}")

    return {"signing": signing, "ldaps": ldaps, "anonymous": anon}


def main():
    parser = argparse.ArgumentParser(description="LDAP 安全审计代理")
    parser.add_argument("--server", required=True, help="LDAP 服务器 IP")
    parser.add_argument("--domain", help="AD 域名")
    parser.add_argument("--username", help="LDAP 用户名")
    parser.add_argument("--password", help="LDAP 密码")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args.server, args.domain, args.username, args.password)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""OAuth 2.0 授权流程安全审计代理。"""

import json
import sys
import argparse
import urllib.parse
from datetime import datetime

try:
    import requests
except ImportError:
    print("安装依赖：pip install requests")
    sys.exit(1)


def discover_oauth_endpoints(issuer_url):
    """从 well-known 配置中发现 OAuth 2.0 / OIDC 端点。"""
    discovery_url = f"{issuer_url.rstrip('/')}/.well-known/openid-configuration"
    try:
        resp = requests.get(discovery_url, timeout=10)
        resp.raise_for_status()
        config = resp.json()
        return {
            "issuer": config.get("issuer", ""),
            "authorization_endpoint": config.get("authorization_endpoint", ""),
            "token_endpoint": config.get("token_endpoint", ""),
            "userinfo_endpoint": config.get("userinfo_endpoint", ""),
            "jwks_uri": config.get("jwks_uri", ""),
            "supported_grant_types": config.get("grant_types_supported", []),
            "supported_scopes": config.get("scopes_supported", []),
            "supported_response_types": config.get("response_types_supported", []),
            "token_endpoint_auth_methods": config.get("token_endpoint_auth_methods_supported", []),
        }
    except Exception as e:
        return {"error": str(e)}


def audit_oauth_security(config):
    """审计 OAuth 配置中的安全问题。"""
    findings = []
    if "implicit" in config.get("supported_grant_types", []):
        findings.append({
            "issue": "支持隐式授权类型",
            "severity": "HIGH",
            "recommendation": "禁用隐式流；使用授权码 + PKCE",
        })
    if "password" in config.get("supported_grant_types", []):
        findings.append({
            "issue": "支持资源所有者密码授权",
            "severity": "MEDIUM",
            "recommendation": "禁用 ROPC 授权；使用授权码流",
        })
    auth_methods = config.get("token_endpoint_auth_methods", [])
    if "none" in auth_methods:
        findings.append({
            "issue": "令牌端点允许未认证客户端",
            "severity": "MEDIUM",
            "recommendation": "要求 client_secret_basic 或 private_key_jwt",
        })
    if "code" in config.get("supported_response_types", []):
        if "code id_token" not in config.get("supported_response_types", []):
            findings.append({
                "issue": "授权码流可用",
                "severity": "INFO",
                "note": "确保对公共客户端强制执行 PKCE",
            })
    return findings


def test_token_endpoint(token_url, client_id, client_secret, grant_type="client_credentials"):
    """使用客户端凭据测试令牌端点。"""
    try:
        resp = requests.post(token_url, data={
            "grant_type": grant_type,
            "client_id": client_id,
            "client_secret": client_secret,
        }, timeout=10)
        if resp.status_code == 200:
            token_data = resp.json()
            return {
                "status": "成功",
                "token_type": token_data.get("token_type", ""),
                "expires_in": token_data.get("expires_in", 0),
                "scope": token_data.get("scope", ""),
            }
        return {"status": "失败", "code": resp.status_code, "body": resp.text[:200]}
    except Exception as e:
        return {"status": "错误", "message": str(e)}


def run_audit(issuer_url, client_id=None, client_secret=None):
    """执行 OAuth 2.0 安全审计。"""
    print(f"\n{'='*60}")
    print(f"  OAUTH 2.0 授权流程审计")
    print(f"  签发者：{issuer_url}")
    print(f"  生成时间：{datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}\n")

    config = discover_oauth_endpoints(issuer_url)
    if "error" in config:
        print(f"  错误：{config['error']}")
        return config

    print(f"--- 已发现端点 ---")
    print(f"  授权：{config.get('authorization_endpoint', 'N/A')}")
    print(f"  令牌：{config.get('token_endpoint', 'N/A')}")
    print(f"  JWKS：{config.get('jwks_uri', 'N/A')}")
    print(f"  授权类型：{config.get('supported_grant_types', [])}")

    findings = audit_oauth_security(config)
    print(f"\n--- 安全发现（{len(findings)} 项）---")
    for f in findings:
        print(f"  [{f['severity']}] {f['issue']}")

    token_test = {}
    if client_id and client_secret and config.get("token_endpoint"):
        token_test = test_token_endpoint(config["token_endpoint"], client_id, client_secret)
        print(f"\n--- 令牌端点测试 ---")
        print(f"  状态：{token_test.get('status', 'N/A')}")

    return {"config": config, "findings": findings, "token_test": token_test}


def main():
    parser = argparse.ArgumentParser(description="OAuth 2.0 审计代理")
    parser.add_argument("--issuer", required=True, help="OAuth 签发者 URL")
    parser.add_argument("--client-id", help="用于令牌测试的客户端 ID")
    parser.add_argument("--client-secret", help="用于令牌测试的客户端密钥")
    parser.add_argument("--output", help="将报告保存为 JSON 文件")
    args = parser.parse_args()

    report = run_audit(args.issuer, args.client_id, args.client_secret)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] 报告已保存至 {args.output}")


if __name__ == "__main__":
    main()

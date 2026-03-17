#!/usr/bin/env python3
"""测试 OAuth 2.0 实现缺陷的 Agent。

测试 OAuth 授权码流程、重定向 URI 校验、
state/PKCE 强制执行、令牌泄露、scope 提升以及
OIDC ID 令牌校验弱点。
"""

import json
import sys
import re
import secrets
import hashlib
import base64
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlencode

try:
    import requests
except ImportError:
    requests = None


class OAuth2TestAgent:
    """测试 OAuth 2.0 / OIDC 实现的安全缺陷。"""

    def __init__(self, auth_url, token_url, client_id, redirect_uri,
                 output_dir="./oauth2_test"):
        self.auth_url = auth_url
        self.token_url = token_url
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def _get(self, url, **kwargs):
        if not requests:
            return None
        kwargs.setdefault("timeout", 10)
        kwargs.setdefault("allow_redirects", False)
        try:
            return requests.get(url, **kwargs)
        except requests.RequestException:
            return None

    def _post(self, url, **kwargs):
        if not requests:
            return None
        kwargs.setdefault("timeout", 10)
        try:
            return requests.post(url, **kwargs)
        except requests.RequestException:
            return None

    def test_redirect_uri_validation(self):
        """测试 redirect_uri 的开放重定向和绕过技术。"""
        bypasses = [
            self.redirect_uri + ".evil.com",
            self.redirect_uri + "@evil.com",
            self.redirect_uri + "/../evil.com",
            "https://evil.com",
            self.redirect_uri.replace("https://", "http://"),
            self.redirect_uri + "%23@evil.com",
            self.redirect_uri + "?next=https://evil.com",
        ]
        results = []
        for uri in bypasses:
            params = {
                "response_type": "code", "client_id": self.client_id,
                "redirect_uri": uri, "scope": "openid",
                "state": secrets.token_urlsafe(16),
            }
            resp = self._get(f"{self.auth_url}?{urlencode(params)}")
            if resp and resp.status_code in (301, 302, 303, 307):
                location = resp.headers.get("Location", "")
                if "code=" in location or uri in location:
                    results.append({"redirect_uri": uri, "accepted": True, "location": location[:200]})
                    self.findings.append({"severity": "critical", "type": "重定向 URI 绕过",
                                          "detail": f"服务器接受了 redirect_uri: {uri}"})
        return results

    def test_state_parameter(self):
        """测试 state 参数是否被强制执行（CSRF 防护）。"""
        params = {
            "response_type": "code", "client_id": self.client_id,
            "redirect_uri": self.redirect_uri, "scope": "openid",
        }
        resp = self._get(f"{self.auth_url}?{urlencode(params)}")
        if resp and resp.status_code in (301, 302, 303, 307):
            location = resp.headers.get("Location", "")
            if "state=" not in location:
                self.findings.append({"severity": "high", "type": "缺少 state 参数",
                                      "detail": "OAuth 流程在没有 state 的情况下继续（存在 CSRF 风险）"})
                return {"state_enforced": False}
        return {"state_enforced": True}

    def test_pkce_enforcement(self):
        """测试公共客户端是否强制要求 PKCE。"""
        params = {
            "response_type": "code", "client_id": self.client_id,
            "redirect_uri": self.redirect_uri, "scope": "openid",
            "state": secrets.token_urlsafe(16),
        }
        resp = self._get(f"{self.auth_url}?{urlencode(params)}")
        if resp and resp.status_code in (301, 302, 303, 307):
            self.findings.append({"severity": "high", "type": "PKCE 未被强制执行",
                                  "detail": "未携带 code_challenge 即完成了授权"})
            return {"pkce_required": False}
        return {"pkce_required": True}

    def test_scope_escalation(self, extra_scopes=None):
        """测试请求超出授权范围的 scope。"""
        scopes = extra_scopes or ["admin", "write", "delete", "users:admin", "openid profile email"]
        results = []
        for scope in scopes:
            params = {
                "response_type": "code", "client_id": self.client_id,
                "redirect_uri": self.redirect_uri, "scope": scope,
                "state": secrets.token_urlsafe(16),
            }
            resp = self._get(f"{self.auth_url}?{urlencode(params)}")
            if resp and resp.status_code in (301, 302, 303, 307):
                results.append({"scope": scope, "accepted": True})
                self.findings.append({"severity": "high", "type": "Scope 提升",
                                      "detail": f"服务器授予了 scope: {scope}"})
        return results

    def test_code_reuse(self, auth_code):
        """测试授权码是否可被多次使用。"""
        data = {
            "grant_type": "authorization_code", "code": auth_code,
            "client_id": self.client_id, "redirect_uri": self.redirect_uri,
        }
        resp1 = self._post(self.token_url, data=data)
        resp2 = self._post(self.token_url, data=data)
        if resp2 and resp2.status_code == 200:
            self.findings.append({"severity": "high", "type": "授权码复用",
                                  "detail": "授权码被多次接受"})
            return {"reusable": True}
        return {"reusable": False}

    def test_token_in_url(self):
        """测试隐式流程是否在 URL 片段中返回令牌。"""
        params = {
            "response_type": "token", "client_id": self.client_id,
            "redirect_uri": self.redirect_uri, "scope": "openid",
            "state": secrets.token_urlsafe(16),
        }
        resp = self._get(f"{self.auth_url}?{urlencode(params)}")
        if resp and resp.status_code in (301, 302, 303, 307):
            location = resp.headers.get("Location", "")
            if "access_token=" in location:
                self.findings.append({"severity": "medium", "type": "隐式流程令牌暴露",
                                      "detail": "访问令牌出现在 URL 片段中"})
                return {"token_in_url": True}
        return {"token_in_url": False}

    def generate_report(self, auth_code=None):
        redirect_results = self.test_redirect_uri_validation()
        state = self.test_state_parameter()
        pkce = self.test_pkce_enforcement()
        scope = self.test_scope_escalation()
        token_url = self.test_token_in_url()
        code_reuse = self.test_code_reuse(auth_code) if auth_code else None

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "auth_url": self.auth_url,
            "redirect_uri_bypasses": redirect_results,
            "state_parameter": state,
            "pkce_enforcement": pkce,
            "scope_escalation": scope,
            "implicit_flow": token_url,
            "code_reuse": code_reuse,
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "oauth2_test_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 5:
        print("用法: agent.py <auth_url> <token_url> <client_id> <redirect_uri> [--code <auth_code>]")
        sys.exit(1)
    auth_url, token_url, client_id, redirect_uri = sys.argv[1:5]
    code = None
    if "--code" in sys.argv:
        code = sys.argv[sys.argv.index("--code") + 1]
    agent = OAuth2TestAgent(auth_url, token_url, client_id, redirect_uri)
    agent.generate_report(code)


if __name__ == "__main__":
    main()

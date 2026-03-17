#!/usr/bin/env python3
"""测试 API 认证弱点的 Agent。

测试 JWT 实现缺陷、未认证端点访问、令牌生命周期问题、
密码策略执行和凭据暴力破解抵抗力，符合 OWASP API2:2023。
"""

import json
import base64
import hmac
import hashlib
import sys
import time
from pathlib import Path
from datetime import datetime

try:
    import requests
except ImportError:
    requests = None


COMMON_JWT_SECRETS = [
    "secret", "password", "123456", "jwt_secret", "supersecret",
    "key", "test", "admin", "changeme", "default",
    "your-256-bit-secret", "my-secret-key", "jwt-secret",
    "s3cr3t", "secret123", "mysecretkey", "apisecret",
]


class APIAuthTestAgent:
    """测试 API 认证机制的弱点。"""

    def __init__(self, base_url, output_dir="./api_auth_test"):
        self.base_url = base_url.rstrip("/")
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings = []

    def _get(self, path, headers=None, timeout=10):
        if not requests:
            return None
        try:
            return requests.get(f"{self.base_url}{path}", headers=headers, timeout=timeout)
        except requests.RequestException:
            return None

    def _post(self, path, data=None, headers=None, timeout=10):
        if not requests:
            return None
        try:
            return requests.post(f"{self.base_url}{path}", json=data,
                                 headers=headers, timeout=timeout)
        except requests.RequestException:
            return None

    def decode_jwt(self, token):
        """不验证签名地解码 JWT 头部和载荷。"""
        parts = token.split(".")
        if len(parts) != 3:
            return None, None
        def pad(s):
            return s + "=" * (4 - len(s) % 4)
        try:
            header = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
            payload = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
            return header, payload
        except Exception:
            return None, None

    def test_unauthenticated_endpoints(self, paths=None):
        """测试端点是否缺少认证。"""
        default_paths = [
            "/users", "/users/me", "/admin/users", "/admin/settings",
            "/health", "/metrics", "/debug", "/actuator", "/actuator/env",
            "/swagger.json", "/api-docs", "/graphql", "/config", "/status",
        ]
        open_endpoints = []
        for path in (paths or default_paths):
            resp = self._get(path)
            if resp and resp.status_code not in (401, 403, 404, 405):
                open_endpoints.append({
                    "path": path,
                    "status": resp.status_code,
                    "preview": resp.text[:100],
                })
                if path not in ("/health", "/status"):
                    self.findings.append({
                        "severity": "high" if "/admin" in path else "medium",
                        "type": "未认证访问",
                        "detail": f"{path} 无需认证即可访问（HTTP {resp.status_code}）",
                    })
        return open_endpoints

    def analyze_jwt(self, token):
        """分析 JWT 令牌的安全问题。"""
        header, payload = self.decode_jwt(token)
        if not header:
            return {"error": "无效的 JWT"}

        issues = []
        if header.get("alg") == "none":
            issues.append({"severity": "critical", "issue": "算法设置为 'none'"})
        if header.get("alg") in ("HS256", "HS384", "HS512"):
            issues.append({"severity": "info", "issue": "对称 HMAC 算法 - 检查是否存在弱密钥"})
        if "exp" not in payload:
            issues.append({"severity": "high", "issue": "无过期声明"})
        elif payload["exp"] - time.time() > 86400:
            ttl_hours = (payload["exp"] - time.time()) / 3600
            issues.append({"severity": "medium", "issue": f"TTL 过长：{ttl_hours:.0f} 小时"})

        sensitive = ["password", "ssn", "credit_card", "secret", "private_key"]
        for field in sensitive:
            if field in payload:
                issues.append({"severity": "high", "issue": f"载荷中含敏感字段 '{field}'"})

        missing_claims = [c for c in ["iss", "aud", "exp", "iat", "sub"] if c not in payload]
        if missing_claims:
            issues.append({"severity": "medium", "issue": f"缺少声明：{missing_claims}"})

        for issue in issues:
            self.findings.append({"severity": issue["severity"], "type": "JWT 问题", "detail": issue["issue"]})

        return {"header": header, "payload": payload, "issues": issues}

    def brute_force_jwt_secret(self, token):
        """使用常见 HMAC 密钥测试 JWT。"""
        header, _ = self.decode_jwt(token)
        if not header or header.get("alg") not in ("HS256", "HS384", "HS512"):
            return None

        parts = token.split(".")
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        signature = parts[2]

        alg_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
        hash_func = alg_map[header["alg"]]

        for secret in COMMON_JWT_SECRETS:
            expected = base64.urlsafe_b64encode(
                hmac.new(secret.encode(), signing_input, hash_func).digest()
            ).decode().rstrip("=")
            if expected == signature:
                self.findings.append({
                    "severity": "critical",
                    "type": "JWT 密钥过弱",
                    "detail": f"JWT 密钥被暴力破解：'{secret}'",
                })
                return secret
        return None

    def test_token_after_logout(self, token, logout_path="/auth/logout"):
        """测试令牌在登出后是否仍然有效。"""
        headers = {"Authorization": f"Bearer {token}"}
        self._post(logout_path, headers=headers)
        resp = self._get("/users/me", headers=headers)
        if resp and resp.status_code == 200:
            self.findings.append({
                "severity": "high",
                "type": "令牌未吊销",
                "detail": "登出后令牌仍有效 - 无服务端吊销机制",
            })
            return True
        return False

    def test_account_enumeration(self, login_path="/auth/login"):
        """通过登录响应差异检查账户枚举。"""
        valid_resp = self._post(login_path,
                                {"username": "admin@example.com", "password": "wrong"})
        invalid_resp = self._post(login_path,
                                  {"username": "nonexistent_xyz@example.com", "password": "wrong"})
        if valid_resp and invalid_resp:
            if valid_resp.text != invalid_resp.text or valid_resp.status_code != invalid_resp.status_code:
                self.findings.append({
                    "severity": "medium",
                    "type": "账户枚举",
                    "detail": "有效账户与无效账户的响应不同",
                })
                return True
        return False

    def generate_report(self, token=None):
        unauth = self.test_unauthenticated_endpoints()
        jwt_analysis = None
        secret_found = None
        if token:
            jwt_analysis = self.analyze_jwt(token)
            secret_found = self.brute_force_jwt_secret(token)

        report = {
            "report_date": datetime.utcnow().isoformat(),
            "base_url": self.base_url,
            "unauthenticated_endpoints": unauth,
            "jwt_analysis": jwt_analysis,
            "secret_found": bool(secret_found),
            "findings": self.findings,
            "total_findings": len(self.findings),
        }
        out = self.output_dir / "api_auth_report.json"
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return report


def main():
    if len(sys.argv) < 2:
        print("用法：agent.py <base_url> [--token <jwt>]")
        sys.exit(1)
    url = sys.argv[1]
    token = None
    if "--token" in sys.argv:
        token = sys.argv[sys.argv.index("--token") + 1]
    agent = APIAuthTestAgent(url)
    agent.generate_report(token)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
OAuth 2.0 授权流程安全审计器

验证 OAuth 2.0 配置，测试 PKCE 实现，
检查令牌安全性，并依据 OAuth 2.1 和 RFC 9700 最佳实践
审计范围（Scope）分配合规性。
"""

import hashlib
import base64
import secrets
import json
import time
import urllib.request
import urllib.error
import ssl
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field


@dataclass
class OAuthConfig:
    """待审计的 OAuth 2.0 配置。"""
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str = ""
    userinfo_endpoint: str = ""
    jwks_uri: str = ""
    issuer: str = ""
    client_id: str = ""
    redirect_uris: List[str] = field(default_factory=list)
    scopes_supported: List[str] = field(default_factory=list)
    grant_types_supported: List[str] = field(default_factory=list)
    response_types_supported: List[str] = field(default_factory=list)
    pkce_required: bool = True
    token_endpoint_auth_methods: List[str] = field(default_factory=list)


@dataclass
class AuditFinding:
    """单条审计发现。"""
    category: str
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    recommendation: str = ""
    reference: str = ""


class PKCEHelper:
    """PKCE 码验证器和挑战码生成工具。"""

    @staticmethod
    def generate_code_verifier(length: int = 128) -> str:
        """生成密码学随机码验证器（43-128 个字符）。"""
        if length < 43 or length > 128:
            raise ValueError("码验证器长度必须在 43 到 128 之间")
        unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
        return ''.join(secrets.choice(unreserved) for _ in range(length))

    @staticmethod
    def generate_code_challenge(code_verifier: str) -> str:
        """从码验证器计算 S256 挑战码。"""
        digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')

    @staticmethod
    def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
        """验证 PKCE 码验证器是否与挑战码匹配。"""
        computed = PKCEHelper.generate_code_challenge(code_verifier)
        return secrets.compare_digest(computed, code_challenge)

    @staticmethod
    def generate_state() -> str:
        """生成密码学随机 State 参数。"""
        return secrets.token_urlsafe(32)


class OAuth2Auditor:
    """依据安全最佳实践审计 OAuth 2.0 配置。"""

    DEPRECATED_GRANTS = ["implicit", "password"]
    SECURE_AUTH_METHODS = [
        "private_key_jwt",
        "tls_client_auth",
        "self_signed_tls_client_auth"
    ]

    def __init__(self, config: OAuthConfig):
        self.config = config
        self.findings: List[AuditFinding] = []

    def audit_all(self) -> List[AuditFinding]:
        """运行所有 OAuth 2.0 安全审计。"""
        self.findings = []
        self._audit_grant_types()
        self._audit_pkce_requirement()
        self._audit_redirect_uris()
        self._audit_scopes()
        self._audit_endpoints_https()
        self._audit_token_endpoint_auth()
        self._audit_response_types()
        self._audit_revocation_endpoint()
        self._audit_jwks_endpoint()
        self._audit_discovery_endpoint()
        return self.findings

    def _audit_grant_types(self):
        """检查已废弃或不安全的授权类型。"""
        for grant in self.config.grant_types_supported:
            if grant in self.DEPRECATED_GRANTS:
                self.findings.append(AuditFinding(
                    category="授权类型",
                    severity="critical",
                    title=f"已废弃的授权类型：{grant}",
                    description=f"'{grant}' 授权类型已在 OAuth 2.1 中移除且存在安全风险。",
                    recommendation=f"移除 '{grant}' 授权类型，改用带 PKCE 的 authorization_code。",
                    reference="RFC 9700 Section 2.1"
                ))

        if "authorization_code" not in self.config.grant_types_supported:
            self.findings.append(AuditFinding(
                category="授权类型",
                severity="high",
                title="不支持授权码（Authorization Code）授权",
                description="最安全的交互式授权类型未启用。",
                recommendation="启用带 PKCE 的 authorization_code 授权类型。",
                reference="OAuth 2.1 Draft"
            ))

        if "refresh_token" not in self.config.grant_types_supported:
            self.findings.append(AuditFinding(
                category="授权类型",
                severity="medium",
                title="不支持刷新令牌（Refresh Token）授权",
                description="没有刷新令牌，用户需要更频繁地重新认证，或访问令牌必须有更长的有效期。",
                recommendation="启用带令牌轮换（Token Rotation）的 refresh_token 授权。",
                reference="RFC 6749 Section 6"
            ))

        if not any(g in self.DEPRECATED_GRANTS for g in self.config.grant_types_supported):
            self.findings.append(AuditFinding(
                category="授权类型",
                severity="info",
                title="未检测到已废弃的授权类型",
                description="所有已配置的授权类型符合 OAuth 2.1 要求。"
            ))

    def _audit_pkce_requirement(self):
        """检查授权码流程是否要求使用 PKCE。"""
        if "authorization_code" in self.config.grant_types_supported:
            if self.config.pkce_required:
                self.findings.append(AuditFinding(
                    category="PKCE",
                    severity="info",
                    title="授权码流程已强制要求 PKCE",
                    description="已正确启用 PKCE 强制执行，可防止授权码截获攻击。"
                ))
            else:
                self.findings.append(AuditFinding(
                    category="PKCE",
                    severity="critical",
                    title="未要求 PKCE",
                    description="无 PKCE 的授权码流程易受授权码截获攻击。",
                    recommendation="对所有授权码请求强制要求 PKCE（code_challenge_method=S256）。",
                    reference="RFC 7636, OAuth 2.1 Draft"
                ))

    def _audit_redirect_uris(self):
        """检查重定向 URI 的安全性。"""
        for uri in self.config.redirect_uris:
            if '*' in uri:
                self.findings.append(AuditFinding(
                    category="重定向 URI",
                    severity="critical",
                    title=f"通配符重定向 URI：{uri}",
                    description="通配符重定向 URI 会引发开放重定向攻击和令牌盗取。",
                    recommendation="使用精确的重定向 URI 匹配，逐一注册每个 URI。",
                    reference="RFC 9700 Section 4.1"
                ))
            elif uri.startswith("http://") and "localhost" not in uri and "127.0.0.1" not in uri:
                self.findings.append(AuditFinding(
                    category="重定向 URI",
                    severity="high",
                    title=f"非 HTTPS 重定向 URI：{uri}",
                    description="HTTP 重定向 URI 会在传输中暴露授权码。",
                    recommendation="所有生产环境重定向 URI 使用 HTTPS。",
                    reference="RFC 6749 Section 3.1.2.1"
                ))
            elif uri.startswith("http://localhost") or uri.startswith("http://127.0.0.1"):
                self.findings.append(AuditFinding(
                    category="重定向 URI",
                    severity="low",
                    title=f"本地回环重定向 URI：{uri}",
                    description="检测到本地回环重定向 URI。按照 RFC 8252，原生应用可以接受。",
                    reference="RFC 8252 Section 7.3"
                ))

        if not self.config.redirect_uris:
            self.findings.append(AuditFinding(
                category="重定向 URI",
                severity="medium",
                title="未配置重定向 URI 用于审计",
                description="无法审计重定向 URI——配置中未提供任何 URI。"
            ))

    def _audit_scopes(self):
        """审计范围配置是否遵循最小权限原则。"""
        overly_broad = ["*", "all", "admin", "root", "superuser"]
        for scope in self.config.scopes_supported:
            if scope.lower() in overly_broad:
                self.findings.append(AuditFinding(
                    category="范围（Scope）",
                    severity="high",
                    title=f"过于宽泛的范围：{scope}",
                    description="此范围授予过多权限，违反了最小权限原则。",
                    recommendation="替换为细粒度范围（例如：read:users, write:orders）。",
                    reference="NIST SP 800-53 AC-6"
                ))

        if self.config.scopes_supported:
            granular_pattern = any(':' in s or '.' in s for s in self.config.scopes_supported)
            if not granular_pattern:
                self.findings.append(AuditFinding(
                    category="范围（Scope）",
                    severity="medium",
                    title="范围可能缺乏细粒度",
                    description="范围未遵循资源:操作模式（如 read:users）。",
                    recommendation="使用资源:操作符号设计范围，实现细粒度访问控制。"
                ))

    def _audit_endpoints_https(self):
        """验证所有 OAuth 端点是否使用 HTTPS。"""
        endpoints = {
            "授权（Authorization）": self.config.authorization_endpoint,
            "令牌（Token）": self.config.token_endpoint,
            "令牌吊销（Revocation）": self.config.revocation_endpoint,
            "用户信息（UserInfo）": self.config.userinfo_endpoint,
            "JWKS": self.config.jwks_uri,
        }
        for name, url in endpoints.items():
            if not url:
                continue
            if not url.startswith("https://"):
                self.findings.append(AuditFinding(
                    category="传输安全",
                    severity="critical",
                    title=f"{name} 端点未使用 HTTPS",
                    description=f"{name} 端点（{url}）未使用 TLS 加密。",
                    recommendation=f"将 {name} 端点配置为使用 HTTPS。",
                    reference="RFC 6749 Section 3.1"
                ))

    def _audit_token_endpoint_auth(self):
        """检查令牌端点的认证方法。"""
        if not self.config.token_endpoint_auth_methods:
            return

        if "client_secret_post" in self.config.token_endpoint_auth_methods and \
           "client_secret_basic" in self.config.token_endpoint_auth_methods:
            self.findings.append(AuditFinding(
                category="客户端认证",
                severity="medium",
                title="支持 Basic/POST 客户端认证",
                description="client_secret_basic 和 client_secret_post 在请求中传输密钥。",
                recommendation="优先使用 private_key_jwt 或 tls_client_auth 以提高安全保障。",
                reference="RFC 9700"
            ))

        has_secure = any(m in self.SECURE_AUTH_METHODS for m in self.config.token_endpoint_auth_methods)
        if has_secure:
            self.findings.append(AuditFinding(
                category="客户端认证",
                severity="info",
                title="支持强客户端认证方法",
                description="服务器支持基于证书或 JWT 的客户端认证。"
            ))

        if "none" in self.config.token_endpoint_auth_methods:
            self.findings.append(AuditFinding(
                category="客户端认证",
                severity="high",
                title="允许未认证的令牌端点访问",
                description="令牌端点接受无客户端认证的请求。",
                recommendation="对公共客户端要求 PKCE，对机密客户端要求客户端认证。"
            ))

    def _audit_response_types(self):
        """检查不安全的响应类型。"""
        insecure_types = ["token", "id_token"]
        for rt in self.config.response_types_supported:
            if rt in insecure_types:
                self.findings.append(AuditFinding(
                    category="响应类型",
                    severity="high",
                    title=f"启用了隐式响应类型：{rt}",
                    description=f"响应类型 '{rt}' 会在浏览器 URL/历史记录中暴露令牌。",
                    recommendation="改用带 PKCE 的 'code' 响应类型。",
                    reference="OAuth 2.1 Draft, RFC 9700"
                ))

    def _audit_revocation_endpoint(self):
        """检查是否配置了令牌吊销端点。"""
        if not self.config.revocation_endpoint:
            self.findings.append(AuditFinding(
                category="令牌吊销",
                severity="high",
                title="未配置令牌吊销端点",
                description="没有吊销端点，泄露的令牌在过期前无法被撤销。",
                recommendation="实现符合 RFC 7009 的令牌吊销端点。",
                reference="RFC 7009"
            ))

    def _audit_jwks_endpoint(self):
        """检查用于令牌验证的 JWKS 端点可用性。"""
        if not self.config.jwks_uri:
            self.findings.append(AuditFinding(
                category="令牌验证",
                severity="medium",
                title="未配置 JWKS URI",
                description="资源服务器需要 JWKS 端点来验证 JWT 签名。",
                recommendation="发布 JWKS 端点用于令牌签名验证。"
            ))

    def _audit_discovery_endpoint(self):
        """检查 OpenID Connect 发现元数据。"""
        if not self.config.issuer:
            return

        discovery_url = f"{self.config.issuer.rstrip('/')}/.well-known/openid-configuration"
        try:
            req = urllib.request.Request(
                discovery_url,
                headers={'User-Agent': 'OAuth2-Auditor/1.0'}
            )
            ctx = ssl.create_default_context()
            response = urllib.request.urlopen(req, context=ctx, timeout=10)

            if response.status == 200:
                metadata = json.loads(response.read().decode('utf-8'))
                self.findings.append(AuditFinding(
                    category="服务发现",
                    severity="info",
                    title="OpenID Connect 发现端点可访问",
                    description=f"发现元数据可在 {discovery_url} 获取"
                ))

                # 检查发现文档中的 PKCE 支持
                if "code_challenge_methods_supported" in metadata:
                    methods = metadata["code_challenge_methods_supported"]
                    if "S256" in methods:
                        self.findings.append(AuditFinding(
                            category="PKCE",
                            severity="info",
                            title="支持 S256 PKCE 方法",
                            description="服务器声明支持 S256 挑战码方法。"
                        ))
                    if "plain" in methods:
                        self.findings.append(AuditFinding(
                            category="PKCE",
                            severity="high",
                            title="支持 Plain PKCE 方法",
                            description="'plain' 挑战码方法不提供安全保护。",
                            recommendation="仅要求 S256，禁用 plain 方法。",
                            reference="RFC 7636 Section 4.2"
                        ))
        except Exception as e:
            self.findings.append(AuditFinding(
                category="服务发现",
                severity="low",
                title="无法访问发现端点",
                description=f"访问 {discovery_url} 时出错：{str(e)}"
            ))

    def generate_report(self) -> str:
        """生成审计报告。"""
        if not self.findings:
            self.audit_all()

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(self.findings, key=lambda f: severity_order.get(f.severity, 5))

        lines = [
            "=" * 70,
            "OAuth 2.0 安全审计报告",
            "=" * 70,
            f"签发方：{self.config.issuer or 'N/A'}",
            f"授权端点：{self.config.authorization_endpoint}",
            f"令牌端点：{self.config.token_endpoint}",
            f"授权类型：{', '.join(self.config.grant_types_supported)}",
            f"PKCE 必须：{self.config.pkce_required}",
            "-" * 70,
            ""
        ]

        by_severity = {}
        for f in sorted_findings:
            by_severity.setdefault(f.severity, []).append(f)

        total = len(self.findings)
        critical = len(by_severity.get("critical", []))
        high = len(by_severity.get("high", []))

        lines.append(f"发现总数：{total}")
        lines.append(f"  严重：{critical} | 高：{high} | 中：{len(by_severity.get('medium', []))} | 低：{len(by_severity.get('low', []))} | 信息：{len(by_severity.get('info', []))}")
        lines.append("")

        for f in sorted_findings:
            icon = {"critical": "[!!!]", "high": "[!!]", "medium": "[!]", "low": "[~]", "info": "[i]"}.get(f.severity, "[?]")
            lines.append(f"{icon} [{f.severity.upper()}] {f.title}")
            lines.append(f"    类别：{f.category}")
            lines.append(f"    {f.description}")
            if f.recommendation:
                lines.append(f"    修复建议：{f.recommendation}")
            if f.reference:
                lines.append(f"    参考：{f.reference}")
            lines.append("")

        overall = "不合规" if critical > 0 else "需要改进" if high > 0 else "合规"
        lines.append("=" * 70)
        lines.append(f"总体结论：{overall}")
        lines.append("=" * 70)

        return "\n".join(lines)


def main():
    """使用示例配置运行 OAuth 2.0 安全审计。"""
    config = OAuthConfig(
        authorization_endpoint="https://auth.example.com/authorize",
        token_endpoint="https://auth.example.com/oauth/token",
        revocation_endpoint="https://auth.example.com/oauth/revoke",
        userinfo_endpoint="https://auth.example.com/userinfo",
        jwks_uri="https://auth.example.com/.well-known/jwks.json",
        issuer="https://auth.example.com",
        client_id="my-app-client",
        redirect_uris=[
            "https://app.example.com/callback",
            "http://localhost:3000/callback"
        ],
        scopes_supported=["openid", "profile", "email", "read:users", "write:users"],
        grant_types_supported=["authorization_code", "refresh_token", "client_credentials"],
        response_types_supported=["code"],
        pkce_required=True,
        token_endpoint_auth_methods=["client_secret_basic", "private_key_jwt"]
    )

    auditor = OAuth2Auditor(config)
    report = auditor.generate_report()
    print(report)

    # PKCE 演示
    print("\n--- PKCE 演示 ---")
    verifier = PKCEHelper.generate_code_verifier(128)
    challenge = PKCEHelper.generate_code_challenge(verifier)
    state = PKCEHelper.generate_state()
    print(f"码验证器：{verifier[:40]}...")
    print(f"挑战码（S256）：{challenge}")
    print(f"State：{state}")
    print(f"验证结果：{PKCEHelper.verify_pkce(verifier, challenge)}")


if __name__ == "__main__":
    main()

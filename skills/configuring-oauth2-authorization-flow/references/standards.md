# 标准与参考 - OAuth 2.0 授权流程

## OAuth 核心标准
- **RFC 6749**：OAuth 2.0 授权框架
  - https://datatracker.ietf.org/doc/html/rfc6749
- **RFC 6750**：OAuth 2.0 授权框架：Bearer Token 使用
  - https://datatracker.ietf.org/doc/html/rfc6750
- **RFC 7636**：代码交换证明密钥（PKCE，Proof Key for Code Exchange）
  - https://datatracker.ietf.org/doc/html/rfc7636
- **RFC 9700**：OAuth 2.0 安全最佳现行实践
  - https://datatracker.ietf.org/doc/html/rfc9700
- **OAuth 2.1 草案**：整合 OAuth 2.0 并强制 PKCE
  - https://oauth.net/2.1/

## Token 标准
- **RFC 7519**：JSON Web Token（JWT）
  - https://datatracker.ietf.org/doc/html/rfc7519
- **RFC 7515**：JSON Web 签名（JWS）
  - https://datatracker.ietf.org/doc/html/rfc7515
- **RFC 9449**：OAuth 2.0 持有证明（DPoP，Demonstrating Proof of Possession）
  - https://datatracker.ietf.org/doc/html/rfc9449
- **RFC 7009**：OAuth 2.0 Token 撤销
  - https://datatracker.ietf.org/doc/html/rfc7009

## OpenID Connect
- **OpenID Connect Core 1.0**：基于 OAuth 2.0 的认证层
  - https://openid.net/specs/openid-connect-core-1_0.html
- **OpenID Connect 发现**：提供者元数据发现
  - https://openid.net/specs/openid-connect-discovery-1_0.html

## 附加授权类型
- **RFC 8628**：OAuth 2.0 设备授权授予
  - https://datatracker.ietf.org/doc/html/rfc8628

## NIST 标准
- **NIST SP 800-63B**：数字身份指南 - 认证
- **NIST SP 800-53 Rev 5**：
  - AC-3：访问执行
  - IA-5：认证器管理
  - SC-13：密码保护
  - SC-23：会话真实性
  - AU-3：审计记录内容

## 实现指南
- **Auth0 PKCE 指南**：https://auth0.com/docs/get-started/authentication-and-authorization-flow/authorization-code-flow-with-pkce
- **Microsoft OIDC 流程**：https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- **Okta OAuth Express**：https://developer.okta.com/blog/2025/07/28/express-oauth-pkce
- **PKCE 解析**：https://oauth.net/2/pkce/

## 安全参考
- **OWASP OAuth 2.0 安全**：常见漏洞和缓解措施
- **OAuth 安全研讨会**：OAuth 攻击向量年度研究

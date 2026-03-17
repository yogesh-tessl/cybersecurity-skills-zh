# API 参考：使用 Okta 实施 SAML SSO

## Okta Admin API 端点

| 端点 | 方法 | 用途 |
|----------|--------|---------|
| `/api/v1/apps` | GET | 列出应用程序（按 SAML 过滤） |
| `/api/v1/apps/{id}/sso/saml/metadata` | GET | 获取 SAML 元数据 XML |
| `/api/v1/apps/{id}/users` | GET | 列出用户分配 |
| `/api/v1/apps/{id}/groups` | GET | 列出组分配 |
| `/api/v1/policies?type=OKTA_SIGN_ON` | GET | 检查 MFA 策略 |

## SAML 安全检查

| 检查项 | 严重性 | 描述 |
|-------|----------|-------------|
| SHA-256 签名 | 高 | SignatureMethod 不得使用 SHA-1 |
| 断言加密 | 中 | 传输中应加密断言 |
| AudienceRestriction | 高 | 必须限制断言受众 |
| 证书过期 | 严重 | 监控签名证书到期时间 |
| SingleLogoutService | 中 | 应配置 SLO 端点 |
| MFA 强制 | 高 | SAML 认证需要 MFA |

## SAML XML 命名空间

| 前缀 | URI |
|--------|-----|
| md | `urn:oasis:names:tc:SAML:2.0:metadata` |
| ds | `http://www.w3.org/2000/09/xmldsig#` |
| saml | `urn:oasis:names:tc:SAML:2.0:assertion` |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | Okta API 通信 |
| `xml.etree.ElementTree` | stdlib | SAML 元数据解析 |
| `ssl` | stdlib | 证书过期检查 |

## 参考资料

- Okta SAML 文档: https://developer.okta.com/docs/concepts/saml/
- Okta API: https://developer.okta.com/docs/reference/api/apps/
- OWASP SAML 安全备忘单: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html

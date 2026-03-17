# API 参考：实施 Google Workspace SSO 配置

## SAML 2.0 端点

| 端点 | URL |
|----------|-----|
| SP ACS URL | `https://accounts.google.com/samlrp/acs?rpid=RPID` |
| SP Entity ID | `google.com/a/DOMAIN` |
| SP 元数据 | `https://accounts.google.com/samlrp/metadata?rpid=RPID` |

## 管理控制台路径

```
管理控制台 > 安全 > 认证 > 使用第三方 IdP 的 SSO
```

## SAML 配置字段

| 字段 | 描述 |
|-------|-------------|
| 登录页面 URL | IdP SSO 端点（需要 HTTPS） |
| 注销页面 URL | IdP SLO 端点 |
| 更改密码 URL | IdP 密码更改页面 |
| 验证证书 | IdP X.509 签名证书（PEM，RSA 2048+） |
| 域特定颁发者 | 在 SAML 颁发者中使用域 |

## 证书验证（Python cryptography）

```python
from cryptography import x509
cert = x509.load_pem_x509_certificate(pem_data)
print(cert.not_valid_after_utc)
print(cert.subject.rfc4514_string())
print(cert.public_key().key_size)
```

## Admin SDK Reports API（登录活动）

```python
from googleapiclient.discovery import build
service = build("admin", "reports_v1", credentials=creds)
activities = service.activities().list(
    userKey="all", applicationName="login",
    eventName="login_success").execute()
```

## 常见 IdP 提供商

| IdP | SAML SSO URL 格式 |
|-----|---------------------|
| Okta | `https://DOMAIN.okta.com/app/APP_ID/sso/saml` |
| Azure AD | `https://login.microsoftonline.com/TENANT/saml2` |
| ADFS | `https://ADFS_HOST/adfs/ls/` |
| Ping Identity | `https://sso.connect.pingidentity.com/sso/sp/initsso` |

### 参考资料

- Google Workspace SSO：https://support.google.com/a/answer/60224
- SAML 2.0 管理指南：https://support.google.com/a/answer/6349809
- Admin SDK：https://developers.google.com/admin-sdk/reports/v1/guides/manage-audit-login

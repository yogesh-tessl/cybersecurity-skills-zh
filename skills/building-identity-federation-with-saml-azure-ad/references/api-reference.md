# API 参考：SAML Azure AD 联合

## 联合元数据 URL
```
https://login.microsoftonline.com/{tenant-id}/federationmetadata/2007-06/federationmetadata.xml
```

## SAML 2.0 端点
| 端点 | URL |
|----------|-----|
| SSO（POST） | `https://login.microsoftonline.com/{tenant}/saml2` |
| SSO（重定向） | `https://login.microsoftonline.com/{tenant}/saml2` |
| 注销 | `https://login.microsoftonline.com/{tenant}/saml2` |

## SP 元数据必填字段
| 字段 | 描述 |
|-------|-------------|
| `entityID` | SP 唯一标识符 |
| `AssertionConsumerService` | ACS URL（POST 绑定） |
| `NameIDFormat` | emailAddress 或 persistent |
| `SingleLogoutService` | SLO URL（可选） |

## XML 命名空间
```python
ns = {
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
}
```

## SAML 绑定
| 绑定 | URI |
|---------|-----|
| HTTP-POST | `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST` |
| HTTP-Redirect | `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect` |
| SOAP | `urn:oasis:names:tc:SAML:2.0:bindings:SOAP` |

## Azure AD Graph API（应用注册）
```
POST https://graph.microsoft.com/v1.0/servicePrincipals
Authorization: Bearer TOKEN
{
  "appId": "app-id",
  "preferredSingleSignOnMode": "saml",
  "loginUrl": "https://app.example.com/login"
}
```

## 验证检查
| 检查项 | 严重级别 |
|-------|----------|
| ACS URL 使用 HTTPS | 高 |
| 证书已存在 | 严重 |
| HTTP-POST 绑定可用 | 中 |
| NameID 格式已配置 | 中 |

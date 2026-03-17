# Google Workspace SSO - 标准参考

## SAML 2.0 标准

### OASIS SAML 2.0 核心
- 断言：认证声明、属性声明
- 协议：AuthnRequest、Response、LogoutRequest
- 绑定：HTTP 重定向、HTTP POST、Artifact
- 配置文件：Web 浏览器 SSO、单点退出

### Google Workspace SAML 要求
- 符合 SAML 2.0 的身份提供商（IdP）
- 断言消费者服务的 HTTP POST 绑定
- 签名的 SAML 断言（推荐 RSA-SHA256）
- NameID 格式：emailAddress（用户的主邮件地址）
- 用于签名验证的 X.509 PEM 证书

## Google Workspace SSO 参数

| 参数 | 值 |
|-----------|-------|
| ACS URL | `https://www.google.com/a/{domain}/acs` |
| Entity ID（域名特定） | `google.com/a/{domain}` |
| Entity ID（通用） | `google.com` |
| NameID 格式 | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` |
| SAML 版本 | 2.0 |
| 绑定 | HTTP-POST |

## 合规映射

### NIST SP 800-63-3（数字身份指南）
- AAL2：多因素认证（在 IdP 强制执行）
- 联合保证级别（FAL1-FAL3）
- 断言保护要求

### SOC 2 - CC6.1
- 单点登录集中化访问控制
- 认证事件审计跟踪
- 通过 IdP 删除用户实现及时撤销权限

### ISO 27001:2022 - A.8.5
- 通过集中化 IdP 实现安全认证
- 通过 SSO 配置强制执行 MFA
- 会话管理控制

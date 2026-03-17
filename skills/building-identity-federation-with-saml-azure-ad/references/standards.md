# 身份联合与 SAML Azure AD - 标准参考

## 联合协议

### SAML 2.0（OASIS）
- 安全断言标记语言（Security Assertion Markup Language）2.0 版本
- 基于 XML 的认证/授权数据交换框架
- 配置文件：Web 浏览器 SSO、增强客户端或代理、单点注销
- 绑定：HTTP Redirect、HTTP POST、HTTP Artifact、SOAP

### WS-Federation（OASIS）
- Web 服务联合语言（Web Services Federation Language）
- AD FS 用于被动联合（基于浏览器）
- Token 类型：SAML 1.1、SAML 2.0

### OpenID Connect
- 基于 OAuth 2.0 构建
- 基于 JSON/REST（相对于 SAML 的 XML）
- Azure AD 作为现代应用程序的主协议
- 使用 JWT token 而非 SAML 断言

## Microsoft Entra ID 联合要求

### 支持的联合协议
| 协议 | 使用场景 | Token 格式 |
|----------|----------|-------------|
| SAML 2.0 | 企业 SSO、第三方应用 | SAML 断言（XML） |
| WS-Federation | 遗留应用、AD FS | SAML token |
| OpenID Connect | 现代 Web/移动应用 | JWT |

### 域联合要求
- 域必须在 Azure AD 中完成验证
- 每个域只能有一个联合配置
- 建议使用密码哈希同步（Password hash sync）作为备份
- Azure AD Connect 用于混合身份同步

## 合规映射

### NIST SP 800-63C - 联合与断言
- FAL1：Bearer 断言，直接呈现
- FAL2：Bearer 断言，附加安全措施
- FAL3：Holder-of-key 断言

### FedRAMP
- IA-2：标识与认证
- IA-5：认证器管理
- IA-8：标识与认证（非组织用户）
- 跨组织访问需要联合

### ISO 27001:2022
- A.5.16：身份管理
- A.5.17：认证信息
- A.8.5：安全认证

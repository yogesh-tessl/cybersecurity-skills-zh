# API 参考：使用 Microsoft Entra 实施无密码认证

## 库

### msal（Microsoft 认证库）
- **安装**: `pip install msal`
- **文档**: https://msal-python.readthedocs.io/
- `ConfidentialClientApplication()` -- 应用注册认证
- `acquire_token_for_client()` -- 客户端凭据流

### Microsoft Graph API
- **基础地址**: `https://graph.microsoft.com/v1.0` 和 `/beta`
- **文档**: https://learn.microsoft.com/en-us/graph/api/overview

## 认证方法策略 API

| 端点 | 描述 |
|----------|-------------|
| `GET /policies/authenticationMethodsPolicy` | 完整认证方法配置 |
| `GET /users/{id}/authentication/methods` | 用户已注册的方法 |
| `GET /users/{id}/authentication/fido2Methods` | 用户的 FIDO2 密钥 |
| `GET /users/{id}/authentication/microsoftAuthenticatorMethods` | Authenticator 设置 |
| `GET /users/{id}/authentication/windowsHelloForBusinessMethods` | WHfB 状态 |

## 条件访问 API

| 端点 | 描述 |
|----------|-------------|
| `GET /identity/conditionalAccess/policies` | 列出 CA 策略 |
| `GET /identity/conditionalAccess/authenticationStrength/policies` | 认证强度策略 |

## 登录日志 API

| 端点 | 描述 |
|----------|-------------|
| `GET /auditLogs/signIns` | 登录活动日志 |
| 过滤器: `authenticationDetails/any(a:a/authenticationMethod eq 'FIDO2 security key')` |

## 认证方法类型
- `fido2AuthenticationMethod` -- FIDO2 安全密钥
- `microsoftAuthenticatorAuthenticationMethod` -- Authenticator 应用
- `windowsHelloForBusinessAuthenticationMethod` -- Windows Hello
- `passwordAuthenticationMethod` -- 传统密码
- `phoneAuthenticationMethod` -- 短信/电话（旧式）
- `emailAuthenticationMethod` -- 邮件 OTP

## 所需 Graph 权限
- `UserAuthenticationMethod.Read.All`
- `Policy.Read.All`
- `AuditLog.Read.All`
- `User.Read.All`

## 外部参考资料
- Entra 无密码认证: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-passwordless
- FIDO2 密钥: https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-passwordless-security-key
- Graph 认证方法: https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview
- 条件访问认证强度: https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths

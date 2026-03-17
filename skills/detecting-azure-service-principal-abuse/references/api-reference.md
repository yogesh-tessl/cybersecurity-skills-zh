# Azure 服务主体滥用检测 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| azure-identity | `pip install azure-identity` | Azure AD 身份验证 |
| requests | `pip install requests` | Microsoft Graph API 客户端 |

## Microsoft Graph API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/v1.0/servicePrincipals` | 列出服务主体 |
| GET | `/v1.0/servicePrincipals/{id}` | 获取服务主体详情和凭据 |
| GET | `/v1.0/servicePrincipals/{id}/appRoleAssignments` | 服务主体角色分配 |
| GET | `/v1.0/directoryRoles` | 列出目录角色 |
| GET | `/v1.0/directoryRoles/{id}/members` | 角色成员（包含服务主体） |
| GET | `/v1.0/auditLogs/signIns` | 服务主体活动的登录日志 |
| GET | `/v1.0/auditLogs/directoryAudits` | 目录更改审计日志 |

## OAuth2 令牌端点

```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
grant_type=client_credentials
scope=https://graph.microsoft.com/.default
```

## 高权限目录角色

| 角色 | 风险 |
|------|------|
| Global Administrator | 完整租户控制 |
| Application Administrator | 可创建/管理所有应用 |
| Cloud Application Administrator | 管理云应用注册 |
| Privileged Role Administrator | 管理角色分配 |

## 服务主体滥用指标

| 指标 | 描述 | 严重性 |
|------|------|--------|
| 多个密码凭据 | 可能的后门持久化 | 高 |
| 未删除的过期凭据 | 凭据卫生缺口 | 中 |
| 具有全局管理员角色的服务主体 | 过度特权的自动化 | 严重 |
| 异常登录位置 | 服务主体凭据被入侵 | 高 |
| 向服务主体添加的新凭据 | 通过凭据注入进行持久化 | 严重 |

## MITRE ATT&CK 映射

| 技术 | ID | 描述 |
|------|----|------|
| 账户操控（Account Manipulation） | T1098 | 向服务主体添加凭据 |
| 有效账户：云（Valid Accounts: Cloud） | T1078.004 | 滥用服务主体凭据 |
| 受信任关系（Trusted Relationship） | T1199 | 滥用多租户服务主体信任 |

## 外部参考资料

- [Microsoft Graph API: Service Principals](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal)
- [Azure AD Sign-in Logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [Detecting Azure AD Backdoors](https://posts.specterops.io/)

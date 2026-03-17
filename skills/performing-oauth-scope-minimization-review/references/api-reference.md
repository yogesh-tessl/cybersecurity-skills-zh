# API 参考：OAuth 权限范围最小化审查

## Microsoft Graph API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/v1.0/servicePrincipals` | GET | 列出企业应用 |
| `/v1.0/oauth2PermissionGrants` | GET | 列出委托权限授予 |
| `/v1.0/oauth2PermissionGrants/{id}` | PATCH | 更新（缩减）授权范围 |
| `/v1.0/oauth2PermissionGrants/{id}` | DELETE | 撤销整个授权 |
| `/v1.0/servicePrincipals/{id}/appRoleAssignments` | GET | 应用权限分配 |
| `/v1.0/auditLogs/signIns` | GET | 用于使用情况分析的登录活动 |

## 认证

```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
grant_type=client_credentials
client_id=<app_id>
client_secret=<secret>
scope=https://graph.microsoft.com/.default
```

## 所需权限

| 权限 | 类型 | 用途 |
|------------|------|---------|
| `Application.Read.All` | 应用程序 | 读取服务主体 |
| `OAuth2PermissionGrant.ReadWrite.All` | 应用程序 | 读取/修改授权 |
| `AuditLog.Read.All` | 应用程序 | 读取登录使用数据 |

## 范围风险分类

| 风险等级 | 审查频率 | 示例 |
|------------|-----------------|----------|
| 严重 | 每月 | Directory.ReadWrite.All, Mail.ReadWrite |
| 高 | 每季度 | Mail.Read, Files.Read.All, User.Read.All |
| 中 | 每半年 | Calendars.Read, Files.ReadWrite |
| 低 | 每年 | User.Read, openid, profile, email |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | Microsoft Graph API HTTP 请求 |

## 参考资料

- Microsoft Graph 权限: https://learn.microsoft.com/en-us/graph/permissions-reference
- OAuth2PermissionGrant 资源: https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant
- Entra 管理员同意: https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-admin-consent-workflow

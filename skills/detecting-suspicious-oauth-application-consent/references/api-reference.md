# API 参考 — 检测可疑的 OAuth 应用授权同意

## 使用的库
- **msal**：Microsoft 身份验证库——用于 Microsoft Graph 的客户端凭据流
- **requests**：支持分页的 Graph API HTTP 客户端

## CLI 接口
```
python agent.py --tenant-id TENANT --client-id CLIENT --client-secret SECRET grants
python agent.py --tenant-id TENANT --client-id CLIENT --client-secret SECRET apps
python agent.py --tenant-id TENANT --client-id CLIENT --client-secret SECRET audit-logs
python agent.py --tenant-id TENANT --client-id CLIENT --client-secret SECRET full --days 30
```

## 核心函数

### `get_access_token(tenant_id, client_id, client_secret)` — MSAL 客户端凭据认证
使用 `ConfidentialClientApplication.acquire_token_for_client()` 配合权限范围
`https://graph.microsoft.com/.default` 获取 Bearer 令牌。

### `graph_get(token, endpoint, params)` — 支持分页的 Graph API GET
处理 `@odata.nextLink` 分页。返回聚合的 `value` 数组。

### `enumerate_oauth_grants(token)` — 列出委托权限授权
调用 `GET /oauth2PermissionGrants`。解析权限范围字符串，标记高风险范围。

### `list_service_principals(token)` — 枚举带验证状态的应用
调用 `GET /servicePrincipals?$top=999`。检查 `verifiedPublisher` 字段。

### `query_consent_audit_logs(token, days)` — 同意事件审计跟踪
调用 `GET /auditLogs/directoryAudits`，过滤 `activityDisplayName eq 'Consent to application'`。
返回用户主体、IP、目标应用和结果。

### `analyze_risk(grants, service_principals)` — 风险评分引擎
评分规则：每个高风险范围 +15，未验证发布者 +25，AllPrincipals 同意 +20。
级别：严重（CRITICAL）>= 70，高（HIGH）>= 50，中（MEDIUM）>= 25，低（LOW）< 25。

### `full_audit(token, days)` — 综合授权同意审计

## Microsoft Graph 端点
| 端点 | 方法 | 所需权限 |
|------|------|---------|
| `/oauth2PermissionGrants` | GET | `Directory.Read.All` |
| `/servicePrincipals` | GET | `Application.Read.All` |
| `/auditLogs/directoryAudits` | GET | `AuditLog.Read.All` |

## 高风险 OAuth 权限范围
Mail.Read、Mail.ReadWrite、Mail.Send、Files.ReadWrite.All、Files.Read.All、
User.ReadWrite.All、Directory.ReadWrite.All、Sites.ReadWrite.All、
Contacts.ReadWrite、MailboxSettings.ReadWrite、People.Read.All、
Calendars.ReadWrite、Notes.ReadWrite.All

## 风险评分
| 因素 | 分值 |
|------|------|
| 每个高风险权限范围 | +15 |
| 未验证发布者 | +25 |
| 管理员同意（AllPrincipals） | +20 |

## 依赖
- `msal` >= 1.24.0
- `requests` >= 2.28.0
- Azure AD 应用注册，需具有 `Application.Read.All`、`AuditLog.Read.All`、`Directory.Read.All` 权限

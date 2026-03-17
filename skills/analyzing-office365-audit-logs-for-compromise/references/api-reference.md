# API 参考 — 分析 Office 365 审计日志以检测账户失陷

## 使用的库
- **msal**：Microsoft 认证库（Authentication Library） — 用于 Graph API 的客户端凭据流
- **requests**：支持分页的 Graph API HTTP 客户端

## CLI 接口
```
python agent.py --tenant-id T --client-id C --client-secret S audit-logs --days 7
python agent.py --tenant-id T --client-id C --client-secret S inbox-rules --user user@domain.com
python agent.py --tenant-id T --client-id C --client-secret S forwarding --user user@domain.com
python agent.py --tenant-id T --client-id C --client-secret S oauth
python agent.py --tenant-id T --client-id C --client-secret S full --users user1@d.com user2@d.com --days 7
```

## 核心函数

### `get_access_token(tenant_id, client_id, client_secret)` — MSAL 认证
使用 `ConfidentialClientApplication.acquire_token_for_client()` 获取
`https://graph.microsoft.com/.default` 范围的令牌。

### `query_audit_logs(token, days)` — 可疑操作检测
查询 `/auditLogs/directoryAudits` 中的 11 种可疑操作：
New-InboxRule、Set-InboxRule、Set-Mailbox、Add-MailboxPermission、
UpdateInboxRules、New-TransportRule 等。

### `check_inbox_rules(token, user_id)` — 转发规则检测
GET `/users/{id}/mailFolders/inbox/messageRules`。检查 `actions` 中的
`forwardTo`、`forwardAsAttachmentTo`、`redirectTo`。标记外部转发
和转发后删除模式。

### `check_mailbox_forwarding(token, user_id)` — SMTP 转发检查
GET `/users/{id}/mailboxSettings`。检查自动回复状态和外部受众。

### `check_oauth_grants(token)` — OAuth 授权审计
GET `/oauth2PermissionGrants`。标记含 Mail.Read、Mail.ReadWrite、
Mail.Send、Files.ReadWrite.All、MailboxSettings.ReadWrite 的授权。

### `full_audit(token, users, days)` — 综合失陷分析

## Microsoft Graph 端点
| 端点 | 方法 | 权限 |
|----------|--------|-----------|
| `/auditLogs/directoryAudits` | GET | `AuditLog.Read.All` |
| `/users/{id}/mailFolders/inbox/messageRules` | GET | `MailboxSettings.Read` |
| `/users/{id}/mailboxSettings` | GET | `MailboxSettings.Read` |
| `/oauth2PermissionGrants` | GET | `Directory.Read.All` |

## 收件箱规则风险评分
| 因素 | 分值 |
|--------|--------|
| 存在转发规则 | +40 |
| 转发后删除 | +25 |
| 外部转发地址 | +20 |
| 标为已读 + 转发 | +15 |

## 监控的可疑操作
New-InboxRule、Set-InboxRule、Set-Mailbox、Add-MailboxPermission、
Set-MailboxJunkEmailConfiguration、Set-OwaMailboxPolicy、New-TransportRule、
Add-RecipientPermission、Set-TransportRule、UpdateInboxRules、
Set-MailboxAutoReplyConfiguration

## 依赖
- `msal` >= 1.24.0
- `requests` >= 2.28.0
- Azure AD 应用具备 `AuditLog.Read.All`、`MailboxSettings.Read`、`Mail.Read` 权限

# API 参考：检测邮件转发规则攻击

## Microsoft Graph API - 收件箱规则

```http
GET https://graph.microsoft.com/v1.0/users/{user-id}/mailFolders/inbox/messageRules
Authorization: Bearer {token}

# 响应
{
  "value": [
    {
      "displayName": "Forward invoices",
      "isEnabled": true,
      "conditions": {"subjectContains": ["invoice", "payment"]},
      "actions": {
        "forwardTo": [{"emailAddress": {"address": "attacker@evil.com"}}],
        "delete": true,
        "markAsRead": true
      }
    }
  ]
}
```

## Exchange Online PowerShell

```powershell
# 列出用户的所有收件箱规则
Get-InboxRule -Mailbox user@company.com | FL Name, ForwardTo, RedirectTo, DeleteMessage

# 查找所有邮箱的转发规则
Get-Mailbox -ResultSize Unlimited | ForEach-Object {
    Get-InboxRule -Mailbox $_.UserPrincipalName |
    Where-Object { $_.ForwardTo -or $_.RedirectTo }
}

# 搜索规则创建的统一审计日志
Search-UnifiedAuditLog -Operations "New-InboxRule","Set-InboxRule" -StartDate (Get-Date).AddDays(-30)
```

## 可疑规则指标

| 指标 | 严重性 | 描述 |
|------|--------|------|
| 外部转发 | HIGH | 转发到非组织域 |
| 转发后删除 | CRITICAL | 转发后删除原始邮件 |
| 财务关键词 | HIGH | 针对发票/付款主题 |
| 转发后标记已读 | HIGH | 隐藏已转发邮件 |
| 移入 RSS/垃圾 | MEDIUM | 将邮件隐藏到不常用文件夹 |

## Splunk SPL 检测

```spl
index=o365 Operation IN ("New-InboxRule", "Set-InboxRule")
| spath output=forward path=Parameters{}.Value
| where isnotnull(forward) AND NOT match(forward, "@company\\.com")
```

## CLI 用法

```bash
python agent.py --token "eyJ..." --user-id user@company.com --org-domain company.com
python agent.py --audit-log exchange_audit.log
```

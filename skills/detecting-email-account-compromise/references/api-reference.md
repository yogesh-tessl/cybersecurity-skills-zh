# 邮件账号攻陷检测 API 参考

## Microsoft Graph API 端点

### 列出收件箱规则
```http
GET https://graph.microsoft.com/v1.0/users/{userId}/mailFolders/inbox/messageRules
Authorization: Bearer {token}
```

### 获取登录日志
```http
GET https://graph.microsoft.com/v1.0/auditLogs/signIns
  ?$filter=createdDateTime ge {startDate}
  &$top=100
Authorization: Bearer {token}
```

### 风险检测（Azure AD P2）
```http
GET https://graph.microsoft.com/v1.0/identityProtection/riskDetections
  ?$filter=riskLevel eq 'high'
Authorization: Bearer {token}
```

### OAuth2 权限授权
```http
GET https://graph.microsoft.com/v1.0/oauth2PermissionGrants
Authorization: Bearer {token}
```

## 使用 MSAL 进行认证

```python
from msal import ConfidentialClientApplication

app = ConfidentialClientApplication(
    client_id="<app-id>",
    client_credential="<secret>",
    authority="https://login.microsoftonline.com/<tenant-id>"
)
token = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
headers = {"Authorization": f"Bearer {token['access_token']}"}
```

## 收件箱规则攻陷指标

| 指标 | 字段 | 说明 |
|------|------|------|
| 外部转发 | `actions.forwardTo` | 规则将邮件转发至外部域 |
| 外部重定向 | `actions.redirectTo` | 规则将邮件重定向至外部地址 |
| 自动删除 | `actions.delete` | 规则自动删除匹配邮件 |
| 财务关键词 | `conditions.subjectContains` | 针对 "invoice"、"payment"、"wire" 等关键词 |

## 登录风险指标

| 信号 | 检测方法 |
|------|----------|
| 不可能旅行 | Haversine 距离 / 时间 > 900 km/h |
| 可疑 User-Agent | userAgent 中包含 python-requests、curl、PowerShell |
| 陌生位置 | 用户首次出现的新国家/地区 |
| 令牌重放 | 相同令牌来自不同 IP |

## CLI 用法

```bash
python agent.py --input audit_data.json --output report.json
```

## 所需 API 权限

- `Mail.Read` - 读取收件箱规则
- `AuditLog.Read.All` - 读取登录和审计日志
- `IdentityRiskEvent.Read.All` - 读取风险检测
- `Directory.Read.All` - 读取 OAuth 权限授权

## 参考资料

- Microsoft Graph API: https://learn.microsoft.com/en-us/graph/api/overview
- Identity Protection APIs: https://learn.microsoft.com/en-us/graph/api/resources/identityprotection-overview
- MSAL Python: https://github.com/AzureAD/microsoft-authentication-library-for-python

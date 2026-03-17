# API 参考：检测 Azure 横向移动

## Microsoft Graph API 端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/v1.0/auditLogs/directoryAudits` | GET | Azure AD 审计事件 |
| `/v1.0/auditLogs/signIns` | GET | 交互式登录日志 |
| `/beta/auditLogs/signIns` | GET | 非交互式 + 服务主体登录 |
| `/v1.0/identityProtection/riskDetections` | GET | 风险检测 |
| `/v1.0/servicePrincipals` | GET | 列出服务主体 |
| `/v1.0/oauth2PermissionGrants` | GET | 委派权限授权 |

## 身份验证（客户端凭据流）

```bash
curl -X POST "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token" \
  -d "grant_type=client_credentials" \
  -d "client_id={app_id}" \
  -d "client_secret={secret}" \
  -d "scope=https://graph.microsoft.com/.default"
```

## Sentinel KQL - 横向移动检测

### OAuth 同意授权（T1550.001）
```kql
AuditLogs
| where OperationName == "Consent to application"
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| extend AppName = tostring(TargetResources[0].displayName)
| project TimeGenerated, InitiatedBy, AppName, Result
```

### 服务主体凭据添加（T1098.001）
```kql
AuditLogs
| where OperationName has_any ("Add service principal credentials", "Update application")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, Target, OperationName
```

### 令牌重放检测（T1528）
```kql
SigninLogs
| summarize IPCount=dcount(IPAddress), IPs=make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 1h)
| where IPCount >= 5
| sort by IPCount desc
```

### 跨租户访问（T1078.004）
```kql
SigninLogs
| where ResourceTenantId != HomeTenantId
| project TimeGenerated, UserPrincipalName, IPAddress, ResourceTenantId, AppDisplayName
```

## 所需 Graph API 权限

| 权限 | 类型 | 用途 |
|------|------|------|
| AuditLog.Read.All | 应用程序 | 读取审计日志 |
| Directory.Read.All | 应用程序 | 读取目录数据 |
| SecurityEvents.Read.All | 应用程序 | 读取风险检测 |
| Policy.Read.All | 应用程序 | 读取条件访问 |

## MITRE ATT&CK Azure 技术

| 技术 | ID | Azure 指标 |
|------|----|-----------|
| 应用程序访问令牌（Application Access Token） | T1550.001 | OAuth 同意授权 |
| 账户操控（Account Manipulation） | T1098.001 | 服务主体凭据添加 |
| 云账户（Cloud Accounts） | T1078.004 | 跨租户登录 |
| 窃取应用程序访问令牌（Steal Application Access Token） | T1528 | 来自多个 IP 的令牌 |

### 参考资料

- Microsoft Graph Audit API: https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit
- Sentinel Hunting Queries: https://github.com/Azure/Azure-Sentinel/tree/master/Hunting%20Queries
- Azure AD Lateral Movement: https://attack.mitre.org/techniques/T1550/001/

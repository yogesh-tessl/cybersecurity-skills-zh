# 检测服务账户滥用——API 参考

## Active Directory PowerShell 模块

### 获取服务账户（基于 SPN）
```powershell
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties `
    ServicePrincipalName, LastLogonDate, Enabled, PasswordLastSet, `
    PasswordNeverExpires, AdminCount, MemberOf
```

### 获取托管服务账户
```powershell
Get-ADServiceAccount -Filter * -Properties `
    PrincipalsAllowedToRetrieveManagedPassword, LastLogonDate
```

### 检查 Kerberos 委派
```powershell
Get-ADUser -Filter {TrustedForDelegation -eq $true} -Properties `
    TrustedForDelegation, TrustedToAuthForDelegation, `
    msDS-AllowedToDelegateTo
```

## Windows 事件日志查询

### 登录类型值
| 类型 | 描述 | 服务账户关注度 |
|------|------|--------------|
| 2 | 交互式 | 高——不应发生 |
| 3 | 网络 | 服务正常行为 |
| 5 | 服务 | 正常 |
| 10 | 远程交互式（RDP） | 高——不应发生 |

### 事件 ID
| ID | 日志 | 描述 |
|----|------|------|
| 4624 | Security | 成功登录 |
| 4625 | Security | 登录失败 |
| 4648 | Security | 显式凭据使用 |
| 4672 | Security | 特殊权限登录 |
| 4720 | Security | 账户创建 |
| 4738 | Security | 账户修改 |

## Microsoft Graph API——服务主体审计

### 列出服务主体
```http
GET https://graph.microsoft.com/v1.0/servicePrincipals
Authorization: Bearer {token}
```

### 列出应用角色分配
```http
GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments
```

### 审计登录日志
```http
GET https://graph.microsoft.com/v1.0/auditLogs/signIns
    ?$filter=appId eq '{service-principal-app-id}'
```

## AWS IAM——服务角色审计

### 列出服务关联角色
```bash
aws iam list-roles --query "Roles[?starts_with(Path, '/aws-service-role/')]"
```

### 获取角色最后使用时间
```bash
aws iam get-role --role-name MyServiceRole \
    --query "Role.RoleLastUsed"
```

### Access Analyzer 发现结果
```bash
aws accessanalyzer list-findings --analyzer-arn {arn} \
    --filter '{"resourceType":{"eq":["AWS::IAM::Role"]}}'
```

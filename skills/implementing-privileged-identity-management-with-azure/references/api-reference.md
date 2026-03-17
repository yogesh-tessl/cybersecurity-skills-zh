# Azure AD PIM Microsoft Graph API 参考

## 认证

```python
import msal

app = msal.ConfidentialClientApplication(
    client_id="<app-id>",
    authority="https://login.microsoftonline.com/<tenant-id>",
    client_credential="<client-secret>"
)
token = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
```

## 所需 API 权限

| 权限 | 类型 | 描述 |
|-----------|------|-------------|
| `RoleManagement.ReadWrite.Directory` | 应用程序 | 管理角色分配 |
| `RoleEligibilitySchedule.ReadWrite.Directory` | 应用程序 | 管理符合条件的分配 |
| `RoleAssignmentSchedule.ReadWrite.Directory` | 应用程序 | 管理活跃分配 |
| `AuditLog.Read.All` | 应用程序 | 读取 PIM 审计日志 |
| `Policy.Read.All` | 应用程序 | 读取角色管理策略 |

## PIM API 端点

### 列出符合条件的角色分配

```
GET /roleManagement/directory/roleEligibilityScheduleInstances
```

### 创建符合条件的分配

```
POST /roleManagement/directory/roleEligibilityScheduleRequests
{
  "action": "adminAssign",
  "justification": "临时访问的业务需求",
  "roleDefinitionId": "<role-id>",
  "directoryScopeId": "/",
  "principalId": "<user-object-id>",
  "scheduleInfo": {
    "startDateTime": "2025-03-01T00:00:00Z",
    "expiration": {
      "type": "afterDuration",
      "duration": "PT8H"
    }
  }
}
```

### 激活符合条件的角色（JIT）

```
POST /roleManagement/directory/roleAssignmentScheduleRequests
{
  "action": "selfActivate",
  "justification": "安全调查需要全局管理员权限",
  "roleDefinitionId": "<role-id>",
  "directoryScopeId": "/",
  "principalId": "me",
  "scheduleInfo": {
    "startDateTime": "2025-03-01T12:00:00Z",
    "expiration": {
      "type": "afterDuration",
      "duration": "PT1H"
    }
  }
}
```

### 列出活跃角色分配

```
GET /roleManagement/directory/roleAssignmentScheduleInstances
```

### 列出角色定义

```
GET /roleManagement/directory/roleDefinitions
```

### 查询 PIM 审计日志

```
GET /auditLogs/directoryAudits?$filter=activityDisplayName eq 'Add member to role completed (PIM activation)' and activityDateTime ge 2025-03-01T00:00:00Z
```

### 获取角色管理策略

```
GET /policies/roleManagementPolicies
```

## 关键角色定义 ID

| 角色 | ID |
|------|-----|
| 全局管理员 | `62e90394-69f5-4237-9190-012177145e10` |
| 安全管理员 | `194ae4cb-b126-40b2-bd5b-6091b380977d` |
| 用户管理员 | `fe930be7-5e62-47db-91af-98c3a49a38b1` |
| Exchange 管理员 | `29232cdf-9323-42fd-ade2-1d097af3e4de` |
| 特权角色管理员 | `e8611ab8-c189-46e8-94e1-60213ab1f814` |

## 计划操作类型

| 操作 | 描述 |
|--------|-------------|
| `adminAssign` | 管理员分配活跃或符合条件的角色 |
| `adminRemove` | 管理员移除角色分配 |
| `adminUpdate` | 管理员更新现有分配 |
| `adminExtend` | 管理员延长即将到期的分配 |
| `adminRenew` | 管理员续期已过期的分配 |
| `selfActivate` | 用户激活符合条件的角色 |
| `selfDeactivate` | 用户停用活跃角色 |
| `selfExtend` | 用户申请延期 |
| `selfRenew` | 用户申请续期 |

## Azure CLI 等效命令

```bash
# 列出 PIM 符合条件的分配
az rest --method GET --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances"

# 列出活跃分配
az rest --method GET --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances"
```

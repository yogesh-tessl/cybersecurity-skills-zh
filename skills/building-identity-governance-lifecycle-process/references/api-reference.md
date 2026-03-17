# API 参考：构建身份治理生命周期流程

## Microsoft Graph API - 身份治理

```python
import requests

token = "Bearer <access_token>"
headers = {"Authorization": token}

# 列出所有用户及登录活动
resp = requests.get(
    "https://graph.microsoft.com/v1.0/users",
    headers=headers,
    params={"$select": "id,displayName,userPrincipalName,accountEnabled,"
            "signInActivity,employeeId,department,jobTitle"}
)

# 列出访问审查
resp = requests.get(
    "https://graph.microsoft.com/v1.0/identityGovernance/"
    "accessReviews/definitions",
    headers=headers,
)

# 检查 MFA 注册状态
resp = requests.get(
    "https://graph.microsoft.com/v1.0/reports/"
    "authenticationMethods/userRegistrationDetails",
    headers=headers,
)

# 列出权限管理访问包
resp = requests.get(
    "https://graph.microsoft.com/v1.0/identityGovernance/"
    "entitlementManagement/accessPackages",
    headers=headers,
)
```

## 关键 Graph API 端点

| 端点 | 用途 |
|----------|---------|
| `/users` | 列出/管理用户身份 |
| `/identityGovernance/accessReviews` | 访问审查活动 |
| `/identityGovernance/entitlementManagement` | 访问包和目录 |
| `/identityGovernance/lifecycleWorkflows` | JML 自动化工作流 |
| `/reports/authenticationMethods` | MFA 注册状态 |
| `/auditLogs/signIns` | 登录活动日志 |

## SailPoint IdentityNow API

```python
# 搜索身份
resp = requests.get(
    "https://<tenant>.api.identitynow.com/v3/search/identities",
    headers={"Authorization": "Bearer <token>"},
    json={"query": {"query": "department:Engineering"}}
)

# 列出访问配置文件
resp = requests.get(
    "https://<tenant>.api.identitynow.com/v3/access-profiles",
    headers={"Authorization": "Bearer <token>"},
)
```

### 参考资料

- Microsoft Graph 身份治理：https://learn.microsoft.com/en-us/graph/api/resources/identitygovernance-overview
- SailPoint IdentityNow API：https://developer.sailpoint.com/docs/api/v3
- Workday REST API：https://community.workday.com/sites/default/files/file-hosting/restapi/

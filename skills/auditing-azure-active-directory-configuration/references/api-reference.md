# API 参考：审计 Azure Active Directory 配置

## azure-identity 身份认证

```python
from azure.identity import DefaultAzureCredential, ClientSecretCredential

# 默认（托管身份、环境变量、CLI）
credential = DefaultAzureCredential()

# 服务主体
credential = ClientSecretCredential(tenant_id, client_id, client_secret)

# 获取 Graph API 令牌
token = credential.get_token("https://graph.microsoft.com/.default")
```

## Microsoft Graph API 端点

| 端点 | 描述 |
|----------|-------------|
| `GET /organization` | 租户信息和已验证域 |
| `GET /directoryRoles` | 列出目录角色 |
| `GET /directoryRoles/{id}/members` | 角色成员 |
| `GET /identity/conditionalAccess/policies` | 条件访问策略 |
| `GET /users?$filter=userType eq 'Guest'` | 来宾用户 |
| `GET /users?$select=signInActivity` | 用户登录活动 |
| `GET /auditLogs/signIns` | 登录日志 |
| `GET /reports/authenticationMethods/userRegistrationDetails` | MFA 注册情况 |

## Python Graph API 辅助函数

```python
import requests

def graph_get(token, endpoint, params=None):
    headers = {"Authorization": f"Bearer {token}"}
    url = f"https://graph.microsoft.com/v1.0{endpoint}"
    return requests.get(url, headers=headers, params=params).json()

# 列出全局管理员
roles = graph_get(token, "/directoryRoles")
for role in roles["value"]:
    if role["displayName"] == "Global Administrator":
        members = graph_get(token, f"/directoryRoles/{role['id']}/members")
```

## 关键条件访问策略字段

```json
{
  "displayName": "Require MFA for admins",
  "state": "enabled",
  "conditions": {
    "users": {"includeUsers": ["All"], "excludeGroups": ["break-glass"]},
    "clientAppTypes": ["all"]
  },
  "grantControls": {
    "builtInControls": ["mfa"]
  }
}
```

## azure-mgmt-authorization（RBAC）

```python
from azure.mgmt.authorization import AuthorizationManagementClient
client = AuthorizationManagementClient(credential, subscription_id)
for assignment in client.role_assignments.list():
    print(assignment.principal_id, assignment.role_definition_id)
```

### 参考资料

- azure-identity: https://pypi.org/project/azure-identity/
- MS Graph API: https://learn.microsoft.com/en-us/graph/api/overview
- azure-mgmt-authorization: https://pypi.org/project/azure-mgmt-authorization/

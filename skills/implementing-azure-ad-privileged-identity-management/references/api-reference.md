# API 参考：Azure AD PIM 审计代理

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 用于 Microsoft Graph API 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --tenant-id YOUR_TENANT_ID \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_SECRET \
  --output-dir /reports/ \
  --output pim_report.json
```

## 函数

### `PIMClient(tenant_id, client_id, client_secret)`
通过 OAuth2 客户端凭据流向 Microsoft Graph API 进行认证。

### `list_role_definitions() -> list`
GET `/roleManagement/directory/roleDefinitions` - 可用的目录角色。

### `list_eligible_assignments() -> list`
GET `/roleManagement/directory/roleEligibilityScheduleInstances` - PIM 有资格角色。

### `list_active_assignments() -> list`
GET `/roleManagement/directory/roleAssignmentScheduleInstances` - 活跃分配。

### `list_role_settings() -> list`
GET `/policies/roleManagementPolicyAssignments` - PIM 策略配置。

### `audit_permanent_assignments(active, eligible) -> list`
识别不通过 PIM 有资格工作流管理的永久角色分配。

### `compute_pim_coverage(active, eligible) -> dict`
计算通过 PIM 管理的分配百分比。

## Microsoft Graph 端点

| 端点 | 用途 |
|----------|---------|
| `POST /oauth2/v2.0/token` | 客户端凭据认证 |
| `GET /roleManagement/directory/roleDefinitions` | 角色目录 |
| `GET /roleManagement/directory/roleEligibilityScheduleInstances` | 有资格分配 |
| `GET /roleManagement/directory/roleAssignmentScheduleInstances` | 活跃分配 |

## 输出格式

```json
{
  "coverage": {"active_assignments": 15, "eligible_assignments": 42, "pim_coverage_pct": 73.7},
  "permanent_assignments": [{"role": "全局管理员", "recommendation": "转换为有资格分配"}],
  "recommendations": ["将 5 个永久分配转换为 PIM 有资格分配"]
}
```

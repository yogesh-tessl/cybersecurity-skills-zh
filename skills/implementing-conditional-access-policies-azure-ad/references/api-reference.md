# API 参考：Azure AD 条件访问审计代理

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 用于 Microsoft Graph API 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --tenant-id TENANT_ID --client-id CLIENT_ID --client-secret SECRET \
  --output-dir /reports/
```

## 函数

### `ConditionalAccessClient(tenant_id, client_id, client_secret)`
通过 OAuth2 客户端凭据向 Microsoft Graph 进行认证。

### `list_policies() -> list`
GET `/identity/conditionalAccess/policies` - 所有条件访问策略。

### `list_named_locations() -> list`
GET `/identity/conditionalAccess/namedLocations` - 用于地理围栏的命名位置。

### `audit_policy(policy) -> dict`
检查：MFA 要求、启用状态、应用覆盖范围、授权控制。

### `check_baseline_policies(policies) -> list`
验证基线要求：管理员的 MFA、阻止旧式认证、要求合规设备。

### `generate_report(client) -> dict`
完整审计，包含每个策略的发现结果和基线差距分析。

## Microsoft Graph 端点

| 端点 | 用途 |
|----------|---------|
| `GET /identity/conditionalAccess/policies` | 列出条件访问策略 |
| `GET /identity/conditionalAccess/namedLocations` | 命名位置 |

## 输出格式

```json
{
  "total_policies": 15, "enabled_policies": 12,
  "summary": {"high_risk": 3, "missing_baselines": 1},
  "baseline_checks": [{"baseline": "管理员必须使用 MFA", "implemented": true}]
}
```

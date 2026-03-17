# API 参考：AWS IAM 权限边界代理

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| boto3 | >=1.28 | 用于 IAM 权限边界管理的 AWS SDK |

## CLI 用法

```bash
python scripts/agent.py \
  --profile security-admin \
  --region us-east-1 \
  --audit \
  --output-dir /reports/ \
  --output iam_boundary_report.json
```

## 函数

### `get_iam_client(profile, region)`
使用可选命名配置文件创建 boto3 IAM 客户端。

### `create_permission_boundary(client, policy_name, allowed_services, allowed_regions) -> dict`
创建用作权限边界的 IAM 策略。包含防止边界被移除的 DenyBoundaryChanges 语句。使用 `client.create_policy()`。

### `attach_boundary_to_role(client, role_name, boundary_arn) -> dict`
调用 `client.put_role_permissions_boundary()` 将边界附加到角色。

### `audit_roles_without_boundary(client) -> list`
分页调用 `client.list_roles()` 并识别缺少 `PermissionsBoundary` 的角色。

### `audit_boundary_effectiveness(client, role_name) -> dict`
调用 `client.get_role()`、`list_attached_role_policies()`、`list_role_policies()` 显示有效策略栈。

### `generate_report(client) -> dict`
编排审计并生成合规报告。

## 使用的 boto3 IAM 方法

| 方法 | 用途 |
|--------|---------|
| `create_policy(PolicyName, PolicyDocument)` | 创建边界策略 |
| `put_role_permissions_boundary(RoleName, PermissionsBoundary)` | 附加边界 |
| `list_roles()` | 枚举所有角色 |
| `get_role(RoleName)` | 获取角色详情（包括边界） |

## 输出格式

```json
{
  "roles_without_boundary_count": 12,
  "roles_without_boundary": [{"role_name": "dev-role", "arn": "arn:aws:iam::..."}],
  "recommendations": ["为 12 个角色附加权限边界"]
}
```

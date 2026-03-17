# API 参考：执行无服务器函数安全审查

## 概述

代理使用 boto3 自动化 Lambda 安全审查，审计执行角色、环境变量中的密钥、已弃用运行时和公开访问配置。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| boto3 | >= 1.28 | AWS SDK，用于 Lambda 和 IAM API 调用 |
| botocore | >= 1.31 | AWS API 错误处理的异常类 |

## 核心函数

### `list_all_functions(client)`
分页获取区域内的所有 Lambda 函数。
- **参数**: `client` - boto3 Lambda 客户端
- **返回**: `list[dict]` - 完整的函数配置对象列表

### `check_deprecated_runtime(runtime)`
检查 Lambda 运行时是否已到达生命周期终止。
- **参数**: `runtime` (str) - Lambda 运行时标识符
- **返回**: `bool` - 若已弃用则返回 True

### `audit_execution_role(iam, role_arn)`
检查附加的 IAM 策略中的通配符操作和 AdministratorAccess。
- **参数**: `iam` - boto3 IAM 客户端, `role_arn` (str)
- **返回**: `list[str]` - 发现描述列表

### `check_env_secrets(env_vars)`
扫描环境变量中的敏感模式（密码、API 密钥、AWS 凭据）。
- **参数**: `env_vars` (dict) - Lambda 环境变量
- **返回**: `list[str]` - 已脱敏的敏感变量发现列表

### `check_public_access(client, function_name)`
检查基于资源的策略和函数 URL 中的未认证访问。
- **参数**: `client` - boto3 Lambda 客户端, `function_name` (str)
- **返回**: `list[str]` - 公开访问发现列表

### `run_review(region="us-east-1")`
协调对所有函数的完整审查。返回结构化报告字典。

## 使用的 AWS API 调用

| API 调用 | 服务 | 用途 |
|----------|---------|---------|
| `list_functions` | Lambda | 枚举所有 Lambda 函数 |
| `get_policy` | Lambda | 获取基于资源的策略 |
| `list_function_url_configs` | Lambda | 检查函数 URL 认证类型 |
| `list_attached_role_policies` | IAM | 获取执行角色上的策略 |
| `get_policy_version` | IAM | 读取策略文档中的通配符 |

## 环境变量

| 变量 | 必需 | 描述 |
|----------|----------|-------------|
| `AWS_ACCESS_KEY_ID` | 是 | AWS 凭据（或使用 IAM 角色） |
| `AWS_SECRET_ACCESS_KEY` | 是 | AWS 凭据（或使用 IAM 角色） |
| `AWS_DEFAULT_REGION` | 否 | 默认为 us-east-1 |

## 输出结构

```json
{
  "total_functions": 34,
  "deprecated_runtimes": [{"function": "name", "runtime": "python3.7"}],
  "role_findings": ["CRITICAL: Role X has AdministratorAccess"],
  "secret_findings": [{"function": "name", "finding": "SENSITIVE: DB_PASSWORD = prod****word"}],
  "public_access_findings": ["PUBLIC ACCESS: func allows public invocation"]
}
```

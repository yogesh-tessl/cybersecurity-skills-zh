# API 参考：保护 AWS Lambda 执行角色

## boto3 Lambda 客户端

### 关键方法
| 方法 | 描述 |
|--------|-------------|
| `list_functions()` | 列出所有带有角色 ARN 和运行时信息的 Lambda 函数 |
| `get_function_configuration()` | 获取函数配置，包括执行角色 |
| `update_function_configuration()` | 更新函数设置（角色、KMS 密钥、日志记录） |
| `create_function_url_config()` | 配置带认证类型的函数 URL |

## boto3 IAM 客户端（角色分析）

| 方法 | 描述 |
|--------|-------------|
| `get_role()` | 获取角色详情，包括信任策略和权限边界 |
| `list_attached_role_policies()` | 列出角色上的托管策略 |
| `list_role_policies()` | 列出内联策略名称 |
| `get_role_policy()` | 获取内联策略文档 |
| `put_role_permissions_boundary()` | 应用权限边界 |
| `simulate_principal_policy()` | 测试有效权限 |
| `create_role()` | 创建带信任策略的新角色 |
| `attach_role_policy()` | 将托管策略附加到角色 |

## boto3 Access Analyzer 客户端

| 方法 | 描述 |
|--------|-------------|
| `validate_policy()` | 根据安全最佳实践验证策略 |
| `start_policy_generation()` | 从 CloudTrail 生成最小权限策略 |
| `get_generated_policy()` | 获取生成的策略结果 |
| `check_no_new_access()` | 验证策略不授予新的访问权限 |

### 信任策略结构
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": {"aws:SourceAccount": "ACCOUNT_ID"}
    }
  }]
}
```

### 权限边界效果
有效权限是以下三者的交集：
1. 基于身份的策略（附加到角色）
2. 权限边界（允许的最大权限）
3. 服务控制策略（组织级别护栏）

## 参考资料
- Lambda 执行角色文档: https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html
- 权限边界: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
- Access Analyzer 策略验证: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html

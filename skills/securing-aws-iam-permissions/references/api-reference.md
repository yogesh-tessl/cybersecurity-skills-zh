# API 参考：保护 AWS IAM 权限

## boto3 IAM 客户端

### 安装
```bash
pip install boto3
```

### 关键方法

| 方法 | 描述 |
|--------|-------------|
| `list_users()` | 列出账户中的所有 IAM 用户 |
| `list_roles()` | 列出所有 IAM 角色 |
| `list_access_keys()` | 列出用户的访问密钥 |
| `get_access_key_last_used()` | 获取访问密钥的最近使用信息 |
| `list_attached_role_policies()` | 列出附加到角色的托管策略 |
| `list_role_policies()` | 列出角色的内联策略名称 |
| `get_role_policy()` | 获取角色的内联策略文档 |
| `list_mfa_devices()` | 列出用户的 MFA 设备 |
| `get_login_profile()` | 检查用户是否具有控制台访问权限 |
| `generate_credential_report()` | 触发凭据报告生成 |
| `get_credential_report()` | 下载凭据报告（CSV，base64 编码） |
| `simulate_principal_policy()` | 测试主体的有效权限 |
| `update_access_key()` | 激活或停用访问密钥 |
| `put_role_permissions_boundary()` | 为角色应用权限边界 |

## boto3 Access Analyzer 客户端

| 方法 | 描述 |
|--------|-------------|
| `create_analyzer()` | 创建 IAM Access Analyzer（类型: ACCOUNT 或 ORGANIZATION） |
| `list_analyzers()` | 列出现有分析器 |
| `list_findings()` | 获取外部访问的活跃发现 |
| `start_policy_generation()` | 从 CloudTrail 生成最小权限策略 |
| `get_generated_policy()` | 按作业 ID 获取已生成的策略 |
| `validate_policy()` | 根据 IAM 最佳实践验证策略 |

### 凭据报告 CSV 字段
| 字段 | 描述 |
|-------|-------------|
| `user` | IAM 用户名 |
| `arn` | 用户 ARN |
| `password_enabled` | 是否设置了控制台密码 |
| `mfa_active` | 是否启用了 MFA |
| `access_key_1_active` | 第一个访问密钥是否处于活跃状态 |
| `access_key_1_last_used_date` | 最近使用时间戳 |
| `access_key_1_last_rotated` | 最近轮换时间戳 |

## 参考资料
- boto3 IAM 文档: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam.html
- IAM Access Analyzer: https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html
- IAM 最佳实践: https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html

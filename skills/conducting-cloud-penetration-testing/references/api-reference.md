# API 参考：云渗透测试 Agent

## 概述

枚举 AWS IAM 用户、角色、跨账户信任、IMDSv1 实例、公开 S3 存储桶和 Lambda 密钥，以识别权限提升路径和错误配置。仅供授权渗透测试使用。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | HTTP API 调用 |
| AWS CLI | >=2.0 | AWS 服务枚举（subprocess） |

## CLI 用法

```bash
python agent.py --profile target-account --output pentest_report.json
```

## 关键函数

### `enumerate_iam_users()`
通过 `aws iam list-users` 列出所有 IAM 用户的用户名、ARN 和创建日期。

### `enumerate_iam_roles()`
列出 IAM 角色，并通过检查 AssumeRolePolicyDocument 主体识别跨账户信任关系。

### `check_imds_v1_instances()`
识别启用了 IMDSv1（`HttpTokens: optional`）的运行中 EC2 实例，这些实例易受 SSRF 凭据窃取攻击。

### `check_public_s3_buckets()`
枚举 S3 存储桶，并通过 `get-bucket-policy-status` 检查每个存储桶的公开策略状态。

### `check_lambda_env_secrets()`
检查 Lambda 函数环境变量中的敏感密钥（password、secret、token、api_key）。

### `test_privesc_create_policy_version(policy_arn)`
测试策略是否允许 `iam:CreatePolicyVersion` 权限，该权限可用于权限提升。

## 使用的 AWS CLI 命令

| 命令 | 用途 |
|------|------|
| `aws iam list-users` | 枚举 IAM 用户 |
| `aws iam list-roles` | 枚举角色和信任策略 |
| `aws ec2 describe-instances` | 检查 IMDS 配置 |
| `aws s3api list-buckets` | 列出 S3 存储桶 |
| `aws s3api get-bucket-policy-status` | 检查公开访问 |
| `aws lambda list-functions` | 枚举 Lambda 函数 |
| `aws lambda get-function-configuration` | 检查环境变量 |
| `aws iam simulate-principal-policy` | 测试 IAM 权限 |

## MITRE ATT&CK 云矩阵映射

| 技术 | ID | 函数 |
|------|----|------|
| 云账户发现（Cloud Account Discovery） | T1087.004 | `enumerate_iam_users` |
| 窃取应用访问令牌（Steal Application Access Token） | T1528 | `check_lambda_env_secrets` |
| 不安全凭据：云实例元数据（Unsecured Credentials: Cloud Instance Metadata） | T1552.005 | `check_imds_v1_instances` |
| 有效账户：云账户（Valid Accounts: Cloud Accounts） | T1078.004 | `enumerate_iam_roles` |

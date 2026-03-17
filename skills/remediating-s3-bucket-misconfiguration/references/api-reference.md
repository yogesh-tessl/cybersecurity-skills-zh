# API 参考：S3 存储桶错误配置修复代理

## 概述

使用 boto3 审计和修复 S3 存储桶安全问题：公开访问阻止（Block Public Access）、存储桶策略、ACL、加密、版本控制和访问日志记录。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| boto3 | >= 1.28 | 用于审计和修复的 AWS S3 API |

## 审计函数

### `check_public_access_block(s3, bucket)`
验证所有四项 S3 阻止公开访问设置是否已启用。
- **返回**: `dict`，包含 `block_config`、`fully_blocked`

### `check_bucket_policy(s3, bucket)`
解析存储桶策略中的 `Principal: "*"` Allow 语句。
- **返回**: `dict`，包含 `public_statements` 列表（风险: CRITICAL）

### `check_bucket_acl(s3, bucket)`
检查 ACL 授权中是否包含 AllUsers 或 AuthenticatedUsers URI。
- **返回**: `dict`，包含 `public_grants` 列表

### `check_encryption(s3, bucket)`
检查默认服务器端加密配置。
- **返回**: `dict`，包含 `encrypted`、`algorithm`（AES256 或 aws:kms）

### `check_versioning(s3, bucket)`
检查版本控制状态和 MFA Delete 配置。
- **返回**: `dict`，包含 `status`、`mfa_delete`

### `check_logging(s3, bucket)`
验证是否已启用具有目标存储桶的访问日志记录。
- **返回**: `dict`，包含 `logging_enabled`、`target_bucket`

### `audit_all_buckets(s3)`
跨所有存储桶执行完整审计，按问题数量排序。
- **返回**: `list[dict]`，包含每个存储桶的风险评级

## 修复函数

### `enable_public_access_block(s3, bucket)`
启用所有四项 S3 阻止公开访问设置。

### `enable_encryption(s3, bucket, algorithm)`
使用存储桶密钥配置默认 SSE-KMS 或 AES256 加密。

### `enable_versioning(s3, bucket)`
在存储桶上启用 S3 版本控制。

## AWS API 调用

| API 调用 | 用途 |
|----------|---------|
| `list_buckets` | 枚举所有存储桶 |
| `get_public_access_block` | 检查阻止配置 |
| `put_public_access_block` | 应用阻止配置 |
| `get_bucket_policy` | 读取存储桶策略 |
| `get_bucket_acl` | 读取 ACL 授权 |
| `get_bucket_encryption` | 检查加密状态 |
| `put_bucket_encryption` | 启用加密 |
| `get_bucket_versioning` | 检查版本控制 |
| `put_bucket_versioning` | 启用版本控制 |
| `get_bucket_logging` | 检查访问日志记录 |

## 环境变量

| 变量 | 必需 | 描述 |
|----------|----------|-------------|
| `AWS_ACCESS_KEY_ID` | 是 | AWS 凭据 |
| `AWS_SECRET_ACCESS_KEY` | 是 | AWS 凭据 |
| `AWS_DEFAULT_REGION` | 否 | 默认: us-east-1 |

## 用法

```bash
python agent.py us-east-1
```

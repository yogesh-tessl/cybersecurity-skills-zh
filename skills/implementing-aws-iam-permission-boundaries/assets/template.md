# AWS IAM 权限边界实施模板

## 边界策略详情

| 字段 | 值 |
|-------|-------|
| 策略名称 | |
| AWS 账户 ID | |
| 目标角色 | （前缀模式，例如 app-*）|
| 允许的服务 | |
| 创建人 | |
| 日期 | |

## 已允许的服务操作

| 服务 | 允许的操作 | 理由 |
|---------|----------------|---------------|
| S3 | s3:* | 应用程序数据存储 |
| DynamoDB | dynamodb:* | 应用程序数据库 |
| Lambda | lambda:* | 无服务器计算 |
| CloudWatch | cloudwatch:*, logs:* | 监控和日志记录 |
| | | |

## 已拒绝的操作（防止权限提升）

| 操作 | 原因 |
|--------|--------|
| iam:DeleteRolePermissionsBoundary | 防止移除边界 |
| iam:DeleteUserPermissionsBoundary | 防止移除边界 |
| iam:CreatePolicyVersion（针对边界）| 防止修改边界 |
| iam:SetDefaultPolicyVersion（针对边界）| 防止修改边界 |

## 测试结果

| 测试用例 | 预期结果 | 实际结果 | 通过/失败 |
|-----------|----------------|---------------|-----------|
| 带边界创建角色 | 成功 | | |
| 不带边界创建角色 | AccessDenied | | |
| 使用允许的服务（如 S3）| 成功 | | |
| 使用被阻止的服务（如 IAM 管理员）| AccessDenied | | |
| 移除自身边界 | AccessDenied | | |
| 修改边界策略 | AccessDenied | | |

## 签署确认

| 角色 | 姓名 | 日期 |
|------|------|------|
| 安全工程师 | | |
| 云架构师 | | |
| DevOps 负责人 | | |

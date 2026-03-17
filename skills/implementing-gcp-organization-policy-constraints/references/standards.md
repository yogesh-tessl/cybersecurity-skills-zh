# 标准与参考 - GCP 组织策略约束

## CIS GCP Foundations Benchmark v3.0

| 章节 | 控制 | 约束 |
|---------|---------|-----------|
| 1.4 | 确保用户管理的服务账户密钥在 90 天内轮换 | iam.disableServiceAccountKeyCreation |
| 3.10 | 确保启用 VPC 流日志 | 不适用（使用自定义约束） |
| 4.4 | 确保为项目启用 OS Login | compute.requireOsLogin |
| 4.5 | 确保禁用串口访问 | compute.disableSerialPortAccess |
| 6.2 | 确保 Cloud SQL 实例不可公开访问 | sql.restrictPublicIp |
| 5.1 | 确保启用统一存储桶级别访问 | storage.uniformBucketLevelAccess |

## NIST 800-53 控制映射

- AC-3：访问强制执行
- AC-6：最小权限
- CM-7：最小功能性
- SC-7：边界保护
- SC-12：加密密钥建立

## Google Cloud 安全最佳实践

- 组织策略的最小权限原则
- 分层策略继承模型
- 强制执行前进行试运行测试
- 将例外管理与基线策略分离

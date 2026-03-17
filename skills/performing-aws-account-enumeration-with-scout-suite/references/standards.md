# 标准与参考资料 - 使用 ScoutSuite 进行 AWS 账户枚举

## 行业标准

### CIS AWS Foundations Benchmark v3.0
- 第 1 节：身份与访问管理
- 第 2 节：日志记录
- 第 3 节：监控
- 第 4 节：网络
- 第 5 节：存储

### AWS 架构完善框架 - 安全支柱
- SEC 1：安全运营工作负载
- SEC 2：管理人员和机器的身份
- SEC 3：管理人员和机器的权限
- SEC 6：保护计算资源
- SEC 8：保护静态数据
- SEC 9：保护传输中的数据

### NIST 800-53 映射控制项
- AC-2：账户管理
- AU-2：审计事件
- AU-6：审计审查、分析和报告
- CM-6：配置设置
- SC-7：边界保护

## ScoutSuite 规则映射

### IAM 规则
| 规则 ID | 描述 | CIS 基准 |
|---------|-------------|---------------|
| iam-root-account-no-mfa | Root 账户未启用 MFA | 1.5 |
| iam-user-no-mfa | IAM 用户无 MFA | 1.10 |
| iam-password-policy-no-uppercase | 弱密码策略 | 1.5 |
| iam-unused-access-key | 访问密钥超 90 天未使用 | 1.12 |
| iam-inline-policy | 内联策略附加到用户 | 1.16 |

### S3 规则
| 规则 ID | 描述 | CIS 基准 |
|---------|-------------|---------------|
| s3-bucket-public-access | 存储桶允许公共访问 | 2.1.5 |
| s3-bucket-no-logging | 服务器访问日志未启用 | 2.1.3 |
| s3-bucket-no-versioning | 版本控制未启用 | 不适用 |
| s3-bucket-no-encryption | 默认加密未设置 | 2.1.1 |

### EC2 规则
| 规则 ID | 描述 | CIS 基准 |
|---------|-------------|---------------|
| ec2-security-group-opens-all-ports | 安全组允许所有流量 | 5.2 |
| ec2-instance-with-public-ip | 实例具有公共 IP | 不适用 |
| ec2-ebs-volume-not-encrypted | EBS 卷未加密 | 2.2.1 |

## 合规框架覆盖
- SOC 2 Type II
- PCI DSS v4.0
- HIPAA 安全规则
- ISO 27001:2022
- GDPR（数据保护控制）

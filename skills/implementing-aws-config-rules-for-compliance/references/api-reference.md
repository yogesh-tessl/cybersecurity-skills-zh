# API 参考：实施 AWS Config 规则以实现合规

## 库

### boto3 -- AWS Config 服务
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/config.html

### 关键方法

| 方法 | 描述 |
|------|------|
| `put_configuration_recorder()` | 创建/更新 Config 记录器 |
| `start_configuration_recorder()` | 启动配置记录 |
| `put_delivery_channel()` | 配置 S3 传输通道 |
| `put_config_rule()` | 部署托管或自定义 Config 规则 |
| `get_compliance_summary_by_config_rule()` | 聚合合规计数 |
| `get_compliance_details_by_config_rule()` | 每条规则的不合规资源 |
| `put_remediation_configurations()` | 设置自动修复操作 |
| `put_configuration_aggregator()` | 多账户合规聚合 |
| `describe_config_rules()` | 列出所有已部署的 Config 规则 |
| `get_aggregate_compliance_details_by_config_rule()` | 跨账户合规情况 |

## 托管规则 Source Identifier

| 规则 | SourceIdentifier |
|------|-----------------|
| S3 禁止公开读取 | `S3_BUCKET_PUBLIC_READ_PROHIBITED` |
| S3 加密 | `S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED` |
| IAM Root 密钥 | `IAM_ROOT_ACCESS_KEY_CHECK` |
| MFA 控制台 | `MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS` |
| SSH 限制 | `INCOMING_SSH_DISABLED` |
| VPC 流日志 | `VPC_FLOW_LOGS_ENABLED` |
| RDS 加密 | `RDS_STORAGE_ENCRYPTED` |
| EBS 加密 | `ENCRYPTED_VOLUMES` |
| CloudTrail 开启 | `CLOUD_TRAIL_ENABLED` |

## SSM 修复文档

| 文档 | 用途 |
|------|------|
| `AWS-DisableS3BucketPublicReadWrite` | 屏蔽 S3 公开访问 |
| `AWS-EnableEBSEncryptionByDefault` | 启用 EBS 加密 |
| `AWS-DisablePublicAccessForSecurityGroup` | 删除 0.0.0.0/0 规则 |

## 合规包
- CIS AWS Foundations Benchmark: `Operational-Best-Practices-for-CIS`
- PCI DSS: `Operational-Best-Practices-for-PCI-DSS`
- NIST 800-53: `Operational-Best-Practices-for-NIST-800-53-rev5`

## 外部参考
- AWS Config 规则列表: https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html
- Config 合规包: https://docs.aws.amazon.com/config/latest/developerguide/conformance-packs.html
- Config 修复: https://docs.aws.amazon.com/config/latest/developerguide/remediation.html

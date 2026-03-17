# API 参考：实施云安全态势管理

## 库

### Prowler（多云 CSPM）
- **安装**: `pip install prowler`
- **文档**: https://docs.prowler.com/
- CLI: `prowler aws --compliance cis_level1 -M json`
- 支持: AWS、Azure、GCP、Kubernetes
- 合规框架: CIS、SOC2、PCI-DSS、HIPAA、NIST 800-53、GDPR

### boto3（AWS 态势检查）
- **安装**: `pip install boto3`
- 关键服务: S3、IAM、EC2、CloudTrail、Config、SecurityHub

### ScoutSuite（多云审计）
- **安装**: `pip install scoutsuite`
- **文档**: https://github.com/nccgroup/ScoutSuite
- CLI: `scout aws --report-dir /tmp/scout-report`

## AWS 态势检查 API

| 服务 | 方法 | 检查项 |
|------|------|--------|
| S3 | `get_public_access_block()` | 公开访问设置 |
| S3 | `get_bucket_encryption()` | 默认加密 |
| IAM | `get_account_summary()` | Root MFA 状态 |
| IAM | `list_access_keys()` | 密钥年龄/轮换 |
| EC2 | `describe_security_groups()` | 开放端口（0.0.0.0/0） |
| CloudTrail | `get_trail_status()` | 日志是否活跃 |
| Config | `describe_config_rules()` | 合规规则 |

## Prowler 检查类别
- IAM：访问密钥、MFA、密码策略、Root 使用情况
- 存储：S3 公开访问、加密、版本控制
- 网络：安全组、VPC 流日志、NACL
- 日志：CloudTrail、Config、VPC 流日志
- 加密：EBS、RDS、S3、KMS 密钥轮换

## 严重程度映射
- **CRITICAL（严重）**: Root MFA 已禁用、CloudTrail 已关闭、数据库公开暴露
- **HIGH（高）**: S3 公开访问、SSH/RDP 开放、卷未加密
- **MEDIUM（中）**: 密钥轮换超过 90 天、缺少标签、流日志关闭
- **LOW（低）**: 信息性发现结果、最佳实践建议

## 外部参考
- Prowler 文档: https://docs.prowler.com/
- ScoutSuite: https://github.com/nccgroup/ScoutSuite
- AWS Security Hub: https://docs.aws.amazon.com/securityhub/
- CIS 基准: https://www.cisecurity.org/benchmark/amazon_web_services

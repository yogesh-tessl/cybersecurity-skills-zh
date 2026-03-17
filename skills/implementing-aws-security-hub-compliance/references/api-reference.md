# API 参考：实施 AWS Security Hub 合规

## 库

### boto3 -- Security Hub + S3 修复
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/securityhub.html

### 关键 Security Hub 方法

| 方法 | 描述 |
|------|------|
| `enable_security_hub()` | 启用带标准的 Security Hub |
| `batch_enable_standards()` | 启用 CIS、FSBP、PCI DSS、NIST |
| `get_findings()` | 使用合规过滤器查询发现结果 |
| `batch_update_findings()` | 更新工作流状态并添加备注 |
| `create_insight()` | 自定义合规聚合视图 |
| `create_finding_aggregator()` | 跨区域整合 |
| `enable_organization_admin_account()` | 组织级管理员委派 |
| `update_organization_configuration()` | 为新账户自动启用 |

### 关键 S3 修复方法

| 方法 | 描述 |
|------|------|
| `put_public_access_block()` | 阻止存储桶所有公开访问 |
| `get_bucket_encryption()` | 检查加密配置 |
| `put_bucket_encryption()` | 启用默认 SSE-S3 或 SSE-KMS |

## 发现结果过滤器

| 过滤字段 | 可选值 |
|---------|--------|
| `ComplianceStatus` | PASSED、FAILED、WARNING、NOT_AVAILABLE |
| `SeverityLabel` | CRITICAL、HIGH、MEDIUM、LOW、INFORMATIONAL |
| `WorkflowStatus` | NEW、NOTIFIED、RESOLVED、SUPPRESSED |
| `RecordState` | ACTIVE、ARCHIVED |
| `GeneratorId` | 用于过滤的标准特定前缀 |

## 合规标准

| 标准 | Generator ID 前缀 |
|------|-----------------|
| AWS FSBP | `aws-foundational-security-best-practices` |
| CIS AWS | `cis-aws-foundations-benchmark` |
| PCI DSS | `pci-dss` |
| NIST 800-53 | `nist-800-53` |

## EventBridge 自动修复模式
- 来源: `aws.securityhub`
- 详情类型: `Security Hub Findings - Imported`
- 目标: 用于自动修复的 Lambda 函数
- 最佳实践: 仅自动修复安全的控制项（S3 公开访问、加密）

## 外部参考
- Security Hub 合规: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html
- ASFF 参考: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html
- 自动修复模式: https://aws.amazon.com/blogs/security/automated-response-and-remediation-with-aws-security-hub/

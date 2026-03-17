# API 参考：实施 AWS Security Hub

## 库

### boto3 -- AWS Security Hub
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/securityhub.html

### 关键方法

| 方法 | 描述 |
|------|------|
| `enable_security_hub()` | 在账户中激活 Security Hub |
| `batch_enable_standards()` | 启用合规标准（CIS、FSBP、PCI） |
| `get_enabled_standards()` | 列出已启用的标准及其状态 |
| `get_findings()` | 使用过滤器检索安全发现结果 |
| `batch_update_findings()` | 更新发现结果状态（解决、抑制） |
| `batch_import_findings()` | 以 ASFF 格式导入自定义发现结果 |
| `create_insight()` | 创建自定义聚合洞察 |
| `create_finding_aggregator()` | 启用跨区域发现结果聚合 |
| `enable_organization_admin_account()` | 指定委派管理员 |
| `update_organization_configuration()` | 为组织成员自动启用 |
| `create_action_target()` | 创建自定义修复操作 |

## 标准 ARN

| 标准 | ARN 模式 |
|------|---------|
| CIS v5.0 | `arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/5.0.0` |
| FSBP v1.0 | `arn:aws:securityhub:{region}::standards/aws-foundational-security-best-practices/v/1.0.0` |
| PCI DSS 3.2.1 | `arn:aws:securityhub:{region}::standards/pci-dss/v/3.2.1` |
| NIST 800-53 r5 | `arn:aws:securityhub:{region}::standards/nist-800-53/v/5.0.0` |

## ASFF 发现结果格式（关键字段）
- `SchemaVersion`: `"2018-10-08"`
- `Id`: 唯一发现结果标识符
- `ProductArn`: 来源产品 ARN
- `Severity.Label`: CRITICAL、HIGH、MEDIUM、LOW、INFORMATIONAL
- `Compliance.Status`: PASSED、FAILED、WARNING、NOT_AVAILABLE
- `Resources[]`: 受影响的 AWS 资源
- `Workflow.Status`: NEW、NOTIFIED、RESOLVED、SUPPRESSED

## EventBridge 集成
- 来源: `aws.securityhub`
- 详情类型: `Security Hub Findings - Imported`
- 过滤条件: `Severity.Label`、`Compliance.Status`、`GeneratorId`

## 外部参考
- Security Hub 用户指南: https://docs.aws.amazon.com/securityhub/latest/userguide/
- ASFF 语法: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html
- Security Hub 控制项: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html

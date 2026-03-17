# 标准参考 - IaC 安全扫描

## CIS 云安全基准

### CIS AWS Foundations Benchmark v3.0
- 直接映射至 Checkov CKV_AWS_* 检查
- 涵盖 IAM、日志记录、监控、网络和存储安全
- 自动扫描验证 100+ 个基准控制

### CIS Azure Foundations Benchmark v2.1
- 映射至 Checkov CKV_AZURE_* 检查
- 涵盖身份、安全中心、存储、数据库和网络控制

### CIS GCP Foundations Benchmark v2.0
- 映射至 Checkov CKV_GCP_* 检查
- 涵盖 IAM、日志记录、网络、VM、存储和数据库控制

## NIST SP 800-53 映射

| NIST 控制 | IaC 检查 | Checkov ID |
|-------------|-----------|------------|
| AC-3 访问强制执行 | S3 存储桶公开访问 | CKV_AWS_18、CKV_AWS_20 |
| AU-2 审计事件 | CloudTrail 已启用 | CKV_AWS_35 |
| SC-8 传输保密性 | HTTPS/TLS 强制执行 | CKV_AWS_2 |
| SC-28 静态保护 | 静态加密 | CKV_AWS_19、CKV_AWS_17 |
| SI-4 系统监控 | CloudWatch/日志记录 | CKV_AWS_24、CKV_AWS_66 |

## OWASP SAMM - 安全架构

### 安全架构级别 2
- 在部署前根据安全标准验证基础设施配置
- 使用自动化工具强制执行架构安全要求

### 安全架构级别 3
- 自定义策略编码组织特定的架构要求
- 持续验证防止配置偏离已批准的模式

## NIST SSDF（SP 800-218）

### PO.1：定义安全要求
- IaC 安全策略将安全要求转化为可强制执行的检查
- 自定义策略捕获组织特定要求

### PW.5：安全配置软件
- PW.5.1：默认将软件配置为安全设置
- IaC 扫描在基础设施配置中强制执行安全默认值

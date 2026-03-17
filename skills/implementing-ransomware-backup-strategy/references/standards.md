# 标准与参考资料 - 勒索软件（Ransomware）备份策略

## 行业标准

### NIST SP 800-209：存储基础设施安全指南
- 定义存储系统（包括备份基础设施）的安全控制措施
- 涵盖存储的访问控制、加密、完整性验证和审计日志
- 第 5.3 节：备份与恢复安全控制

### NIST IR 8374：勒索软件风险管理
- 将备份列为恢复（Recover）职能中的关键控制措施
- 建议维护离线加密备份并定期测试
- 强调备份管理的凭据隔离

### CISA #StopRansomware 指南（2023 年，2025 年更新）
- 规定 3-2-1 备份规则作为基线，建议扩展为 3-2-1-1-0
- 要求备份凭据与生产域隔离
- 需要有文档记录且经过测试的恢复程序

### CIS Controls v8
- 控制项 11：数据恢复
  - 11.1：建立并维护数据恢复流程
  - 11.2：执行自动化备份
  - 11.3：保护恢复数据（加密、访问控制）
  - 11.4：建立并维护恢复数据的隔离实例（气隙/不可变）
  - 11.5：测试数据恢复

### ISO 27001:2022
- A.8.13：信息备份
- A.8.14：信息处理设施的冗余

## 监管要求

### PCI DSS v4.0
- 要求 9.4.1：备份介质实物安全保护
- 要求 12.10.1：事件响应计划（Incident Response Plan）包含恢复程序

### HIPAA 安全规则
- 45 CFR 164.308(a)(7)：应急计划，包括数据备份、灾难恢复、紧急模式运营
- 45 CFR 164.312(a)(2)(ii)：紧急访问程序

### SOX
- 第 302/404 条：财务报告内部控制必须包含数据备份与恢复的 IT 控制

## 厂商文档

### Veeam
- 强化存储库指南：https://helpcenter.veeam.com/docs/backup/vsphere/hardened_repository.html
- SureBackup：https://helpcenter.veeam.com/docs/backup/vsphere/surebackup_job.html
- 不可变性：https://helpcenter.veeam.com/docs/backup/vsphere/immutability.html

### AWS
- S3 对象锁：https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- AWS 备份保险库锁：https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html

### Azure
- 不可变 Blob 存储：https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview
- Azure 备份不可变保险库：https://learn.microsoft.com/en-us/azure/backup/backup-azure-immutable-vault-concept

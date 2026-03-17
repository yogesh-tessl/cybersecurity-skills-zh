# 标准 - 在 Splunk 中构建威胁情报富化

## 威胁情报标准

### STIX（结构化威胁信息表达）
- 版本 2.1 是表示威胁情报的当前标准
- 定义对象：Indicator（指标）、Malware（恶意软件）、Attack Pattern（攻击模式）、Threat Actor（威胁行为者）、Campaign（攻击活动）
- 用作 TI 平台与 SIEM 之间的交换格式

### TAXII（受信自动化指标信息交换）
- STIX 数据的传输机制
- TAXII 2.1 提供用于情报源采集的 RESTful API
- 支持 Collection 和 Channel 共享模型

### OpenIOC
- Mandiant 用于共享 IOC 的开放框架
- 基于 XML 格式的指标定义

### OCSF（开放网络安全架构框架）
- 用于标准化安全事件数据的行业标准
- 版本 1.0 于 BlackHat 2023 发布

## Splunk CIM 数据模型（用于 TI）

| 数据模型 | TI 关联字段 |
|---------|-----------|
| Network_Traffic | src_ip、dest_ip、dest_port |
| Web | url、http_user_agent、domain |
| Email | src_user、file_hash、url |
| Endpoint | process_hash、file_hash、dest |
| Authentication | src_ip、user、app |
| DNS | query、answer、src_ip |

## IOC 类型与置信度级别

| IOC 类型 | Splunk 字段 | 置信度阈值 |
|---------|-----------|---------|
| IP 地址 | ip_intel | > 70% |
| 域名 | domain_intel | > 70% |
| 文件哈希（SHA256）| file_intel | > 80% |
| URL | url_intel | > 75% |
| 邮件地址 | email_intel | > 80% |

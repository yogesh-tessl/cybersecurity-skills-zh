# 标准 — SIEM 日志源接入（Log Source Onboarding in SIEM）

## 通用信息模型（Common Information Models）

| SIEM 平台 | 模式 | 文档 |
|---|---|---|
| Splunk | CIM（通用信息模型，Common Information Model） | docs.splunk.com |
| Elastic | ECS（Elastic 通用模式，Elastic Common Schema） | elastic.co/guide/en/ecs |
| Microsoft Sentinel | ASIM（Azure Sentinel 信息模型，Azure Sentinel Information Model） | learn.microsoft.com |
| Google Chronicle | UDM（统一数据模型，Unified Data Model） | cloud.google.com/chronicle |
| 行业标准 | OCSF（开放网络安全模式框架，Open Cybersecurity Schema Framework） | ocsf.io |

## 日志采集协议

| 协议 | 端口 | 使用场景 | 安全性 |
|---|---|---|---|
| Syslog UDP | 514 | 网络设备、基础转发 | 无 |
| Syslog TCP | 514 | 可靠传输 | 无 |
| Syslog TLS | 6514 | 加密 syslog | TLS 1.2+ |
| HTTP/S | 443/8088 | REST API, HEC (Splunk) | TLS |
| Windows WEF | 5985/5986 | Windows 事件转发（Windows Event Forwarding） | Kerberos/TLS |
| SNMP | 161/162 | 网络设备监控 | SNMPv3 |
| S3/Blob | N/A | 云日志存储 | IAM/SAS |

## NIST SP 800-92 日志管理指南

- 建立日志管理基础设施
- 定义日志保留要求
- 确保日志数据完整性（防篡改证据）
- 跨所有来源配置时间同步
- 实施日志审查与分析规程

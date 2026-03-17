# API 参考：内部威胁调查

## 数据来源

| 来源 | 日志类型 | 关键字段 |
|------|----------|----------|
| DLP 系统 | 文件传输、USB 连接 | user, action, file_path, bytes, device_id |
| 电子邮件网关 | 发送/接收/转发邮件 | sender, recipient, subject, attachment_size |
| VPN / 认证日志 | 认证事件 | user, timestamp, source_ip, result |
| 云访问代理 | SaaS 应用活动 | user, app, action, data_volume |
| 门禁日志 | 物理访问事件 | user, location, timestamp, direction |

## Microsoft Graph API（适用于 Microsoft 365 环境）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/auditLogs/signIns` | GET | 用户登录活动日志 |
| `/security/alerts` | GET | 安全告警，包括 DLP |
| `/users/{id}/activities` | GET | 用户活动记录 |
| `/users/{id}/mailFolders/{id}/messages` | GET | 电子邮件消息（电子发现） |

## Exabeam UEBA API

| 端点 | 说明 |
|------|------|
| `/api/users/{user}/timeline` | 带风险评分的用户活动时间线 |
| `/api/users/{user}/risk` | 当前风险评分和影响因素 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `csv` | 标准库 | 解析导出的日志文件 |
| `json` | 标准库 | 报告生成和数据交换 |
| `datetime` | 标准库 | 时间戳解析和时间窗口分析 |
| `requests` | >=2.28 | 访问 UEBA 和 SIEM 平台 API |

## 参考资料

- CISA 内部威胁指南：https://www.cisa.gov/topics/physical-security/insider-threat-mitigation
- NIST SP 800-53（PS-6 访问协议）：https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
- Microsoft Purview 内部风险：https://learn.microsoft.com/en-us/purview/insider-risk-management
- MITRE 内部威胁：https://attack.mitre.org/techniques/T1078/

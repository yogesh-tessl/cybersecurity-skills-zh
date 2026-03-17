# 标准与参考 - 实施 Mimecast 定向攻击防护

## MITRE ATT&CK 参考
- **T1566.001**：钓鱼：鱼叉式钓鱼附件
- **T1566.002**：钓鱼：鱼叉式钓鱼链接
- **T1534**：内部鱼叉式钓鱼
- **T1598**：信息钓鱼
- **T1656**：身份冒充
- **T1204.001**：用户执行：恶意链接
- **T1204.002**：用户执行：恶意文件

## Mimecast TTP 组件
| 组件 | 版本 | 关键功能 |
|---|---|---|
| URL Protect | 当前版本 | 预投递保留（2025 年 11 月默认启用） |
| Attachment Protect | 当前版本 | Safe File + 动态沙箱 |
| Impersonation Protect | 当前版本 | Hit 1（VIP）/ Hit 3（默认） |
| Internal Email Protect | 当前版本 | 基于日志记录的内部邮件扫描 |

## 合规对齐
- **CIS Controls v8 控制 9.2**：使用 DNS 过滤服务
- **CIS Controls v8 控制 9.6**：阻止不必要的文件类型
- **NIST SP 800-177**：可信电子邮件
- **SOC 2 CC6.1**：逻辑和物理访问控制
- **ISO 27001 A.8.23**：Web 过滤

## 冒充防护指标
| 指标 | 描述 | 权重 |
|---|---|---|
| 显示名称匹配 | 外部发件人使用内部 VIP 显示名称 | 高 |
| 域名相似性 | 发件人域名在视觉上与内部域名相似 | 高 |
| 回复地址不匹配 | 回复地址与发件地址不同 | 中 |
| 首次出现 | 收件人的首次发件人 | 中 |
| 头部异常 | 异常的邮件路由或缺少认证 | 中 |

## 集成点
- 通过连接器和日志记录与 Microsoft 365 集成
- 通过网关路由与 Google Workspace 集成
- 通过 syslog 或 API 与 SIEM 集成（Splunk、QRadar、Sentinel）
- 通过 Mimecast API 与 SOAR 平台集成
- 通过 Active Directory / Azure AD 进行目录同步

# 标准与参考资料：使用邮件网关检测鱼叉式钓鱼

## MITRE ATT&CK 参考
- **T1566.001**：钓鱼：鱼叉式钓鱼附件
- **T1566.002**：钓鱼：鱼叉式钓鱼链接
- **T1566.003**：钓鱼：通过服务的鱼叉式钓鱼
- **T1598.002**：信息钓鱼：鱼叉式钓鱼附件
- **T1598.003**：信息钓鱼：鱼叉式钓鱼链接
- **T1534**：内部鱼叉式钓鱼

## NIST 指南
- **NIST SP 800-177 Rev.1**：可信电子邮件
- **NIST SP 800-53 Rev.5**：SI-8 垃圾邮件防护，SI-3 恶意代码防护
- **NIST CSF**：PR.AT（意识与培训）、DE.CM（安全持续监控）

## CIS Controls v8
- **CIS Control 9**：电子邮件和 Web 浏览器防护
  - 9.1：确保仅使用已批准的浏览器和邮件客户端
  - 9.2：使用 DNS 过滤服务
  - 9.3：维护并执行基于网络的 URL 过滤
  - 9.6：阻止不必要的文件类型
  - 9.7：部署并维护邮件服务器反恶意软件防护

## 邮件网关功能矩阵

| 功能 | Microsoft Defender | Proofpoint | Mimecast | Barracuda |
|---|---|---|---|---|
| 身份冒充检测 | 反钓鱼策略 | Impostor Classifier | Brand Exploit Protect | Impersonation Protection |
| URL 沙箱分析 | Safe Links | URL Defense | URL Protect | Link Protection |
| 附件沙箱 | Safe Attachments | Targeted Attack Protection | Attachment Protect | Advanced Threat Protection |
| DMARC 执行 | 内置 | 内置 | DMARC Analyzer | 内置 |
| AI/ML 检测 | 是（多模型） | NexusAI | 是 | 是 |
| 用户举报 | Report Message 插件 | PhishAlarm | 内置 | Phishline |
| SIEM 集成 | Microsoft Sentinel | Splunk, QRadar | Splunk, Sentinel | 多种 |
| 自动修复（ZAP） | 是 | CLEAR | 是 | 是 |

## 鱼叉式钓鱼检测指标

| 指标 | 权重 | 描述 |
|---|---|---|
| 显示名称冒充 VIP | 高 | 发件人显示名与受保护用户相同但邮件地址不同 |
| 相似域名 | 高 | 域名与合法域名仅差 1-2 个字符 |
| 首次向 VIP 发送 | 中 | 无历史沟通记录 |
| 紧迫性关键词 | 中 | "紧急"、"立即"、"电汇"、"机密" |
| Reply-to 不匹配 | 高 | Reply-to 与 From 地址不同 |
| 外部发件人使用内部品牌 | 高 | 邮件模仿内部模板 |
| 新注册域名 | 高 | 发送域名注册时间不足 30 天 |
| 认证失败 | 高 | SPF/DKIM/DMARC 验证失败 |

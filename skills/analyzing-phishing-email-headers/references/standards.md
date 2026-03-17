# 标准与参考：分析钓鱼电子邮件头

## RFC 标准
- **RFC 5321（SMTP）**: 简单邮件传输协议 - 定义电子邮件传输方式和 Received 头结构
- **RFC 5322（互联网邮件格式）**: 定义电子邮件头字段语法，包括 From、To、Date、Message-ID
- **RFC 7208（SPF）**: 发件人策略框架 - 根据域名策略验证发件人 IP 的机制
- **RFC 6376（DKIM）**: 域名密钥识别邮件 - 电子邮件消息的密码学认证
- **RFC 7489（DMARC）**: 基于域的邮件认证、报告和一致性
- **RFC 8601（Authentication-Results）**: 用于指示邮件认证状态的邮件头字段

## NIST 指南
- **NIST SP 800-177 Rev.1**: 可信电子邮件 - 电子邮件安全全面指南，包括头认证
- **NIST SP 800-45 Ver.2**: 电子邮件安全指南

## MITRE ATT&CK 参考
- **T1566.001**: 钓鱼（Phishing）: 鱼叉式钓鱼附件（Spearphishing Attachment）
- **T1566.002**: 钓鱼: 鱼叉式钓鱼链接（Spearphishing Link）
- **T1566.003**: 钓鱼: 通过服务进行鱼叉式钓鱼（Spearphishing via Service）
- **T1534**: 内部鱼叉式钓鱼（Internal Spearphishing）

## 行业标准
- **M3AAWG 最佳实践**: 邮件、恶意软件和移动反滥用工作组电子邮件认证建议
- **DMARC.org**: DMARC 部署指南行业联盟
- **反钓鱼工作组（APWG）**: 钓鱼活动趋势报告

## 关键头字段参考

| 头字段 | RFC | 用途 |
|--------|-----|------|
| Received | RFC 5321 | 记录每个 SMTP 跳跃 |
| From | RFC 5322 | 显示发件人地址 |
| Return-Path | RFC 5321 | 信封发件人（退信地址） |
| Authentication-Results | RFC 8601 | SPF/DKIM/DMARC 结果 |
| DKIM-Signature | RFC 6376 | 密码学签名 |
| Message-ID | RFC 5322 | 唯一邮件标识符 |
| X-Originating-IP | 非标准 | 发件人 IP（提供商特定） |
| X-Mailer | 非标准 | 邮件客户端识别 |

## 合规框架
- **PCI DSS 4.0**: 要求 5 - 保护所有系统和网络免受恶意软件侵害
- **ISO 27001:2022**: A.8.23 - Web 过滤；A.5.14 - 信息传输
- **SOC 2**: CC6.1 - 逻辑和物理访问控制

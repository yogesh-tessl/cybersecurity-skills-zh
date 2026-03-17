# API 参考：测试邮件头部注入

## CRLF 编码变体

| 编码 | 表示方式 | 说明 |
|----------|---------------|-------------|
| `%0A` | LF | URL 编码的换行符 |
| `%0D%0A` | CRLF | URL 编码的回车符 + 换行符 |
| `%0D` | CR | URL 编码的回车符 |
| `%250A` | 双重编码 LF | 绕过单次解码 |
| `\n` | 原始 LF | 直接换行字符 |

## 可注入头部

| 头部 | 影响 | 严重性 |
|--------|--------|----------|
| Cc: | 向攻击者发送副本 | High |
| Bcc: | 向攻击者发送隐藏副本 | High |
| From: | 邮件伪造 | Medium |
| Reply-To: | 网络钓鱼重定向 | Medium |
| Subject: | 主题覆盖 | Low |
| Content-Type: | 正文注入 | High |
| To: | 添加收件人 | High |

## 常见注入点

| 端点 | 字段 | 风险 |
|----------|-------|------|
| /contact | email, name, subject | 头部注入 |
| /share | to, from | 收件人注入 |
| /invite | email | 批量邀请滥用 |
| /forgot-password | email | 向攻击者 CC 重置 Token |
| /api/send-email | to, subject, body | 完全控制 |

## 攻击场景

| 场景 | 技术 |
|----------|-----------|
| 垃圾邮件中继 | 注入含大量收件人的 BCC |
| 网络钓鱼 | 覆盖 From/Reply-To |
| 密码重置劫持 | CC 重置 Token 邮件 |
| 内容覆盖 | MIME 边界注入 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | HTTP 表单提交 |
| `json` | stdlib | 报告生成 |

## 参考资料

- OWASP 邮件注入：https://owasp.org/www-community/attacks/Email_Injection
- swaks SMTP 测试：https://www.jetmore.org/john/code/swaks/
- mailhog：https://github.com/mailhog/MailHog

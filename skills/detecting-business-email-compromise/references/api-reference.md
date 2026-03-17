# API 参考：检测商业电子邮件攻击（BEC）

## Python email 库

```python
import email
from email import policy

# 解析 .eml 文件
with open("message.eml") as f:
    msg = email.message_from_file(f, policy=policy.default)

msg.get("From")                # 发件人头字段
msg.get("Reply-To")            # Reply-To 头字段
msg.get("Authentication-Results")  # SPF/DKIM/DMARC 结果
body = msg.get_body(preferencelist=("plain", "html"))
body.get_content()             # 解码后的正文文本
```

## 认证头字段结果含义

| 结果 | 含义 |
|------|------|
| `spf=pass` | 发件人 IP 已被域名 SPF 记录授权 |
| `spf=fail` | 发件人 IP 不在 SPF 记录中 |
| `dkim=pass` | DKIM 签名有效 |
| `dkim=fail` | DKIM 签名无效或缺失 |
| `dmarc=pass` | SPF 或 DKIM 与 From 域名对齐 |
| `dmarc=fail` | SPF 和 DKIM 均未与 From 域名对齐 |

## BEC 攻击类型（FBI IC3 分类）

| 类型 | 描述 |
|------|------|
| CEO 欺诈 | 冒充高管要求电汇转账 |
| 发票欺诈 | 伪造发票并篡改银行账户信息 |
| 账号攻陷 | 利用被攻陷的邮箱发起付款请求 |
| 律师冒充 | 以紧急法律事务为由要求汇款 |
| 数据窃取 | 向 HR 索取 W-2 表或个人身份信息 |

## BEC 指标正则表达式模式

```python
# 财务紧迫性
r"\b(wire transfer|bank transfer|routing number)\b"
# 保密施压
r"\b(confidential|do not share|keep this between us)\b"
# 礼品卡欺诈
r"\b(gift card|bitcoin|crypto|western union)\b"
# 账户变更
r"\b(change.*(bank|account|payment))\b"
```

## Microsoft Graph API — 邮件安全

```http
GET https://graph.microsoft.com/v1.0/me/messages?$filter=internetMessageHeaders/any(h: h/name eq 'Authentication-Results')
Authorization: Bearer {token}
```

## CLI 用法

```bash
python agent.py --email-file suspicious.eml --vip-names "John Smith" "Jane CEO"
python agent.py --scan-dir /var/mail/quarantine/ --vip-names "CFO Name"
```

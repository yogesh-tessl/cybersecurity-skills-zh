# API 参考：狩猎鱼叉式网络钓鱼指标

## 邮件头分析

```python
import email
from email import policy

msg = email.message_from_file(open("suspect.eml"), policy=policy.default)
print(msg["From"], msg["Return-Path"], msg["Received"])
print(msg["Authentication-Results"])  # SPF/DKIM/DMARC
```

## 可疑附件类型

| 扩展名 | 风险 | 技术 |
|--------|------|------|
| `.exe`、`.scr`、`.dll` | 严重 | T1566.001 |
| `.xlsm`、`.docm` | 高 | T1566.001（宏） |
| `.iso`、`.img`、`.lnk` | 高 | T1566.001（MOTW 绕过） |
| `.html`、`.htm` | 高 | HTML 走私 |
| `.zip`、`.rar` | 中 | 包含载荷的压缩包 |

## Splunk SPL——钓鱼检测

```spl
index=email sourcetype=exchange
| where match(attachment_name, "(?i)\.(exe|scr|iso|lnk|docm|xlsm|hta)$")
| stats count by sender, recipient, attachment_name, subject
| where count > 3
```

## KQL——Microsoft Defender for Office 365

```kql
EmailAttachmentInfo
| where FileType in ("exe", "scr", "iso", "lnk", "docm", "xlsm")
| join kind=inner EmailEvents on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, FileName
```

## 钓鱼 URL 模式

```python
patterns = [
    r"https?://bit\.ly/",           # URL 缩短服务
    r"https?://\d+\.\d+\.\d+\.\d+", # 基于 IP 的 URL
    r"https?://[^/]*login[^/]*\.",   # 凭据收割
    r"https?://[^/]*\.(top|xyz)/",   # 可疑顶级域名
]
```

## SPF/DKIM/DMARC 验证

```python
import spf
result, _, _ = spf.check2(ip="1.2.3.4", sender="user@example.com", helo="mail.example.com")
# result: 'pass', 'fail', 'softfail', 'neutral', 'none'
```

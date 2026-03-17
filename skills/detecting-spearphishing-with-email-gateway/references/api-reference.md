# API 参考：通过邮件网关检测鱼叉式钓鱼

## Python email 模块

### 解析 EML 文件
```python
import email
from email import policy

with open("message.eml", "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)
```

### 安全相关头字段
| 头字段 | 用途 |
|--------|------|
| `Received-SPF` | SPF 检查结果 |
| `Authentication-Results` | SPF、DKIM、DMARC 综合结果 |
| `DKIM-Signature` | DKIM 签名信息 |
| `ARC-Authentication-Results` | ARC 链路结果 |
| `X-Mailer` | 发送所用客户端 |
| `Return-Path` | 信封发件人 |

### Authentication-Results 示例值
```
Authentication-Results: mx.google.com;
    dkim=pass header.d=example.com;
    spf=pass smtp.mailfrom=example.com;
    dmarc=pass
```

## SPF 记录查询
```bash
dig TXT example.com | grep "v=spf1"
# v=spf1 include:_spf.google.com ~all
```

### SPF 结果含义
| 结果 | 含义 |
|------|------|
| `pass` | 授权发件人 |
| `fail` | 未授权（拒绝） |
| `softfail` | 未授权（接受但标记） |
| `neutral` | 无明确声明 |
| `none` | 无 SPF 记录 |

## DKIM 验证
```bash
opendkim-testkey -d example.com -s selector -vvv
```

## DMARC 记录
```bash
dig TXT _dmarc.example.com
# v=DMARC1; p=reject; rua=mailto:dmarc@example.com
```

## Microsoft Defender for Office 365 API

### 获取邮件威胁评估
```http
POST https://graph.microsoft.com/v1.0/informationProtection/threatAssessmentRequests
Authorization: Bearer {token}

{
  "contentType": "mail",
  "expectedAssessment": "block",
  "category": "phishing",
  "mailInfo": {
    "internetMessageId": "<message-id>"
  }
}
```

## Proofpoint TAP API

### 获取已拦截邮件
```http
GET https://tap-api-v2.proofpoint.com/v2/siem/messages/blocked
    ?sinceSeconds=3600
Authorization: Basic {base64_credentials}
```

### 响应字段
| 字段 | 描述 |
|------|------|
| `spamScore` | 垃圾邮件置信度（0-100） |
| `phishScore` | 钓鱼置信度（0-100） |
| `threatsInfoMap` | 威胁详情数组 |
| `fromAddress` | 信封发件人 |

## Mimecast API — URL 防护

### 解码 Mimecast URL
```http
POST https://api.mimecast.com/api/ttp/url/decode-url
Authorization: MC {access-key}:{secret-key}

{
  "data": [{"url": "https://protect.mimecast.com/..."}]
}
```

# API 参考：电子邮件头部分析工具

## Python email 模块

### 解析 EML 文件
```python
import email
from email import policy

with open("phishing.eml", "r") as f:
    msg = email.message_from_file(f, policy=policy.default)

msg["From"]           # From 头部
msg["To"]             # To 头部
msg["Subject"]        # 主题行
msg["Message-ID"]     # 唯一消息标识符
msg["Reply-To"]       # Reply-To 地址
msg["Return-Path"]    # 信封发件人
msg.get_all("Received")  # 所有 Received 头部（列表）
msg.get_all("Authentication-Results")  # 认证结果
```

### 正文和附件提取
```python
body = msg.get_body(preferencelist=("html", "plain"))
content = body.get_content()

for part in msg.walk():
    if part.get_content_disposition() == "attachment":
        filename = part.get_filename()
        data = part.get_payload(decode=True)
```

## dig - DNS 记录查询

### SPF 记录
```bash
dig TXT example.com +short
# 输出: "v=spf1 include:_spf.google.com ~all"
```

### DKIM 记录
```bash
dig TXT selector1._domainkey.example.com +short
```

### DMARC 记录
```bash
dig TXT _dmarc.example.com +short
# 输出: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
```

## pyspf - SPF 验证（Python）

### 语法
```python
import spf
result, explanation = spf.check2(
    i="203.0.113.45",            # 发送 IP
    s="sender@example.com",       # 信封发件人
    h="mail.example.com"          # HELO 主机名
)
# 结果: pass（通过）, fail（失败）, softfail（软失败）, neutral（中性）, none（无）, temperror（临时错误）, permerror（永久错误）
```

## dkimpy - DKIM 验证（Python）

### 语法
```python
import dkim
with open("email.eml", "rb") as f:
    message = f.read()
result = dkim.verify(message)
# 返回 True/False
```

## AbuseIPDB - IP 声誉

### API 端点
```bash
curl -G "https://api.abuseipdb.com/api/v2/check" \
  -H "Key: YOUR_API_KEY" \
  -H "Accept: application/json" \
  -d "ipAddress=203.0.113.45" -d "maxAgeInDays=90"
```

### 响应字段
| 字段 | 描述 |
|------|------|
| `abuseConfidenceScore` | 0-100 的滥用置信度 |
| `totalReports` | 滥用报告数量 |
| `countryCode` | 来源国家 |
| `isp` | 互联网服务提供商 |

## VirusTotal - 域名/URL 声誉

### 域名查询
```bash
curl -H "x-apikey: YOUR_KEY" \
  "https://www.virustotal.com/api/v3/domains/suspicious.com"
```

### URL 扫描
```bash
curl -X POST "https://www.virustotal.com/api/v3/urls" \
  -H "x-apikey: YOUR_KEY" \
  -d "url=http://suspicious-url.com/login"
```

## whois - 域名注册信息

### 语法
```bash
whois suspicious-domain.com
```

### 关键字段
- `Registrar` - 域名注册商
- `Creation Date` - 域名注册时间
- `Registrant` - 域名所有者信息
- `Name Server` - 权威 DNS 服务器

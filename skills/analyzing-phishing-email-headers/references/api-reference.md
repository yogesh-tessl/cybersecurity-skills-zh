# API 参考：钓鱼电子邮件头分析

## Python email 模块

### 解析邮件文件
```python
import email
with open("message.eml", "r") as f:
    msg = email.message_from_string(f.read())

print(msg["From"])
print(msg["Subject"])
print(msg.get_all("Received"))
print(msg["Authentication-Results"])
```

### 提取正文
```python
if msg.is_multipart():
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            body = part.get_payload(decode=True).decode()
```

## 取证关键邮件头字段

| 头字段 | 用途 |
|--------|------|
| `Received` | 邮件服务器路由链（底部为来源） |
| `From` | 声明的发件人（可被伪造） |
| `Return-Path` | 退信用的信封发件人 |
| `Reply-To` | 回复目标（钓鱼邮件：通常与 From 不同） |
| `Authentication-Results` | SPF/DKIM/DMARC 判定结果 |
| `Received-SPF` | SPF 检查结果 |
| `DKIM-Signature` | DKIM 密码学签名 |
| `X-Mailer` | 发送软件 |
| `Message-ID` | 唯一邮件标识符 |
| `X-Originating-IP` | 原始发件人 IP |

## 身份验证检查

### SPF 状态值

| 值 | 含义 |
|----|------|
| `pass` | 发件人 IP 已授权 |
| `fail` | 发件人 IP 未授权 |
| `softfail` | 未授权但不拒绝 |
| `neutral` | 该域名无 SPF 策略 |
| `none` | 无 SPF 记录 |

### DKIM 验证
```bash
opendkim-testmsg < message.eml
# 或查看 Authentication-Results: dkim=pass header.d=example.com
```

### DMARC 策略检查
```bash
dig _dmarc.example.com TXT
# v=DMARC1; p=reject; rua=mailto:dmarc@example.com
```

## 钓鱼检测指标

| 指标 | 严重级别 | 描述 |
|------|---------|------|
| SPF 失败 | HIGH | 发件人 IP 不在域名 SPF 记录中 |
| Reply-To 不匹配 | HIGH | Reply-To 与 From 地址不同 |
| 显示名中含邮件地址 | HIGH | 显示名包含电子邮件地址 |
| IP 地址 URL | HIGH | 链接指向原始 IP 地址 |
| 紧迫性关键词 | MEDIUM | 主题包含"urgent"、"action required" |
| URL 缩短服务 | MEDIUM | 链接使用 bit.ly、tinyurl 等 |
| 新注册域名 | MEDIUM | 发送域名最近注册 |
| PHPMailer X-Mailer | MEDIUM | 批量邮件发送软件 |

## msgconvert（Perl）

### 将 MSG 转换为 EML
```bash
msgconvert message.msg               # 输出 message.eml
msgconvert --outfile out.eml msg.msg  # 指定输出文件
```

## emlAnalyzer（Python）

### 安装与使用
```bash
pip install eml-analyzer
emlAnalyzer -i message.eml --header --html --attachments
```

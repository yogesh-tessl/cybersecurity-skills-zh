# API 参考：网络钓鱼举报按钮工作流

## 电子邮件解析（Python email 模块）
```python
from email import policy
from email.parser import BytesParser

with open("report.eml", "rb") as f:
    msg = BytesParser(policy=policy.default).parse(f)
headers = {
    "from": msg["From"], "subject": msg["Subject"],
    "reply_to": msg["Reply-To"], "received": msg.get_all("Received")
}
```

## 网络钓鱼指标（Phishing Indicators）
| 指标 | 权重 | 描述 |
|-----------|--------|-------------|
| Reply-To 不匹配 | 20 | From 与 Reply-To 不一致 |
| SPF/DKIM 验证失败 | 25 | 邮件认证失败 |
| 可疑语言模式 | 10 | 紧迫性/凭据相关词汇 |
| 可疑 URL | 15 | 已知恶意顶级域名或跳转链接 |
| 危险附件 | 30 | 可执行文件扩展名 |

## VirusTotal URL 扫描
```
GET https://www.virustotal.com/api/v3/urls/{url_id}
x-apikey: YOUR_KEY
```
URL ID = base64url(url) 或 sha256(url)

## 危险文件扩展名
| 类别 | 扩展名 |
|----------|-----------|
| 可执行文件 | `.exe`, `.scr`, `.bat`, `.cmd` |
| 脚本文件 | `.js`, `.vbs`, `.ps1`, `.hta` |
| 磁盘镜像 | `.iso`, `.img`, `.vhd` |
| 压缩文件 | `.zip`（密码保护）、`.rar` |
| 文档文件 | `.docm`, `.xlsm`（启用宏） |

## 裁决分类（Verdict Classification）
| 分数 | 裁决 | 操作 |
|-------|---------|--------|
| >= 50 | 钓鱼（Phishing） | 封锁发件人、隔离邮件、创建工单 |
| 25-49 | 可疑（Suspicious） | 需分析师人工审查 |
| < 25 | 良性（Benign） | 关闭举报、通知用户 |

## 工单系统集成
```
POST /api/v2/tickets
Authorization: Bearer TOKEN
{
  "title": "Phishing Report: ...",
  "severity": "high",
  "description": "...",
  "indicators": ["Reply-To mismatch", ...]
}
```

## Microsoft Report Message 插件
```
POST https://graph.microsoft.com/v1.0/users/{id}/messages/{msgId}/move
{"destinationId": "phishing-mailbox-id"}
```

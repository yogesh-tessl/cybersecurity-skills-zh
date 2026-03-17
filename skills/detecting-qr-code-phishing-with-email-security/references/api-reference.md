# API 参考：二维码网络钓鱼检测

## pyzbar — 二维码/条形码解码

### 安装
```bash
pip install pyzbar Pillow
# Linux 系统：apt-get install libzbar0
```

### 核心函数
```python
from pyzbar.pyzbar import decode
from PIL import Image

results = decode(Image.open("qr.png"))
for r in results:
    print(r.type)     # "QRCODE"
    print(r.data)     # b"https://..."
    print(r.rect)     # Rect(left=40, top=40, width=200, height=200)
```

### 解码对象属性
| 属性 | 类型 | 描述 |
|------|------|------|
| `data` | bytes | 解码内容 |
| `type` | str | 条码类型（QRCODE、EAN13 等） |
| `rect` | Rect | 边界矩形 |
| `polygon` | list | 角点坐标 |
| `quality` | int | 解码质量评分 |

## Python email 模块 — EML 解析

### 解析 EML 文件
```python
import email
from email import policy

with open("message.eml", "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)

subject = msg["Subject"]
sender = msg["From"]
```

### 遍历 MIME 部分
```python
for part in msg.walk():
    ctype = part.get_content_type()
    if ctype.startswith("image/"):
        payload = part.get_payload(decode=True)
        filename = part.get_filename()
```

## URL 风险分析指标

### 可疑顶级域名列表
`.xyz`、`.top`、`.club`、`.work`、`.buzz`、`.tk`、`.ml`、`.ga`、`.cf`、`.gq`

### 钓鱼 URL 模式
| 模式 | 风险 |
|------|------|
| 域名中含 IP 地址 | 高 |
| 域名超过 40 个字符 | 中 |
| 使用 HTTP（无 TLS） | 中 |
| 子域名 3 层及以上 | 中 |
| URL 短链接 | 高 |
| 路径中含 Base64 | 高 |

## Microsoft Defender for Office 365 — Safe Links API

### 检查 URL 信誉
```http
POST https://graph.microsoft.com/v1.0/security/tiIndicators
Content-Type: application/json
Authorization: Bearer {token}

{
  "targetProduct": "Azure Sentinel",
  "threatType": "Phishing",
  "url": "https://suspicious-domain.xyz/login"
}
```

## VirusTotal URL 扫描 API

### 提交 URL
```http
POST https://www.virustotal.com/api/v3/urls
x-apikey: {API_KEY}
Content-Type: application/x-www-form-urlencoded

url=https://suspicious-domain.xyz
```

### 响应字段
| 字段 | 描述 |
|------|------|
| `data.attributes.last_analysis_stats.malicious` | 标记为恶意的引擎数 |
| `data.attributes.last_analysis_stats.harmless` | 标记为安全的引擎数 |
| `data.attributes.categories` | URL 分类 |

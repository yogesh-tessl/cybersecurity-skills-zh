# API 参考：实施端点 DLP 控制

## 敏感数据模式

| 模式 | 正则表达式 | 严重性 |
|------|-----------|--------|
| SSN | `\d{3}-\d{2}-\d{4}` | HIGH |
| 信用卡 | `4[0-9]{12}(?:[0-9]{3})?` | HIGH |
| AWS 密钥 | `AKIA[0-9A-Z]{16}` | CRITICAL |
| 私钥 | `-----BEGIN.*PRIVATE KEY-----` | CRITICAL |
| API 密钥 | `api[_-]?key\s*[:=]\s*[a-zA-Z0-9]{20,}` | HIGH |

## DLP 通道

| 通道 | 监控方法 |
|------|---------|
| USB/可移动设备 | 设备事件日志 |
| 云存储 | URL/域名过滤 |
| 电子邮件 | 附件扫描 |
| 剪贴板 | 进程监控 |
| 打印 | 打印后台处理程序事件 |

## Microsoft Purview DLP API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
resp = requests.get(
    "https://graph.microsoft.com/v1.0/security/alerts_v2",
    headers=headers,
    params={"$filter": "category eq 'DataLossPrevention'"})
```

## CrowdStrike Falcon DLP

```bash
curl -X GET "https://api.crowdstrike.com/dlp/entities/policies/v1" \
  -H "Authorization: Bearer $TOKEN"
```

## 文件扫描

```python
from pathlib import Path
import re
SENSITIVE_EXTS = {".pem", ".key", ".env", ".kdbx", ".pfx"}
for f in Path("/data").rglob("*"):
    if f.suffix in SENSITIVE_EXTS or re.search(r"AKIA", f.read_text()):
        print(f"警告：{f}")
```

### 参考资料

- Microsoft Purview DLP: https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp
- CrowdStrike Falcon DLP: https://www.crowdstrike.com/platform/data-protection/

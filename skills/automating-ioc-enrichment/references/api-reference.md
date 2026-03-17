# API 参考：自动化 IOC 富化

## VirusTotal API v3

### IP 查询

```python
import requests
resp = requests.get(
    "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4",
    headers={"x-apikey": VT_KEY},
)
stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
print(stats["malicious"], "/", sum(stats.values()))
```

### 文件哈希查询

```python
resp = requests.get(
    f"https://www.virustotal.com/api/v3/files/{sha256}",
    headers={"x-apikey": VT_KEY},
)
```

### 域名查询

```python
resp = requests.get(
    f"https://www.virustotal.com/api/v3/domains/{domain}",
    headers={"x-apikey": VT_KEY},
)
```

## AbuseIPDB API v2

```python
resp = requests.get(
    "https://api.abuseipdb.com/api/v2/check",
    headers={"Key": ABUSE_KEY, "Accept": "application/json"},
    params={"ipAddress": "1.2.3.4", "maxAgeInDays": 90},
)
data = resp.json()["data"]
print("置信度:", data["abuseConfidenceScore"])
print("报告数:", data["totalReports"])
```

## Shodan API

```python
import shodan
api = shodan.Shodan(SHODAN_KEY)
info = api.host("1.2.3.4")
print("端口:", info.get("ports"))
print("漏洞:", info.get("vulns"))
```

## STIX 2.1 导出

```python
from stix2 import Indicator, Bundle
indicator = Indicator(
    pattern="[ipv4-addr:value = '1.2.3.4']",
    pattern_type="stix",
    valid_from="2025-01-01T00:00:00Z",
    confidence=85,
)
bundle = Bundle(objects=[indicator])
```

## 速率限制

| API | 免费版 | 企业版 |
|-----|-----------|------------|
| VirusTotal | 4 次请求/分钟 | 500 次请求/分钟 |
| AbuseIPDB | 1000 次请求/天 | 5000 次请求/天 |
| Shodan | 1 次请求/秒 | 10 次请求/秒 |

### 参考资料

- VirusTotal API: https://docs.virustotal.com/reference/overview
- AbuseIPDB API: https://docs.abuseipdb.com/
- stix2 库: https://pypi.org/project/stix2/
- Shodan: https://shodan.readthedocs.io/

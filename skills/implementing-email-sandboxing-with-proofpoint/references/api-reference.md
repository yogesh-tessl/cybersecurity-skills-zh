# API 参考：使用 Proofpoint 实施邮件沙箱

## Proofpoint TAP SIEM API

```python
import requests
resp = requests.get(
    "https://tap-api-v2.proofpoint.com/v2/siem/all",
    auth=(principal, secret),
    params={"sinceSeconds": 3600, "format": "json"})
data = resp.json()
# 键：messagesDelivered、messagesBlocked、clicksPermitted、clicksBlocked
```

## TAP API 端点

| 端点 | 描述 |
|------|------|
| `/v2/siem/all` | 所有威胁事件 |
| `/v2/siem/messages/blocked` | 仅拦截的邮件 |
| `/v2/siem/messages/delivered` | 已投递的威胁邮件 |
| `/v2/siem/clicks/blocked` | 被拦截的 URL 点击 |
| `/v2/siem/clicks/permitted` | 已放行的 URL 点击 |

## 威胁类别

| 类别 | 描述 | 严重性 |
|------|------|--------|
| Malware | 恶意附件 | CRITICAL |
| Phish | 凭据收集钓鱼 | HIGH |
| Impostor | BEC/欺骗 | HIGH |
| Spam | 垃圾邮件 | LOW |

## URL Defense 配置

```json
{
  "url_defense": {
    "rewrite_all_urls": true,
    "real_time_scanning": true,
    "sandbox_detonation": true,
    "click_time_protection": true
  }
}
```

## Splunk 集成

```spl
index=proofpoint sourcetype=tap:siem
| where classification="malicious"
| stats count by sender, threatType, subject
```

### 参考资料

- Proofpoint TAP API: https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation
- Proofpoint Email Protection: https://www.proofpoint.com/us/products/email-security-and-protection

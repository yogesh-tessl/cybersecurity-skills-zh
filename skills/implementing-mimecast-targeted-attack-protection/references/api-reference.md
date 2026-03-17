# API 参考：实施 Mimecast 定向攻击防护

## Mimecast API 身份验证

```python
import requests
headers = {"Authorization": "MC access_key:secret_key",
           "x-mc-app-id": "app-id"}
resp = requests.post("https://us-api.mimecast.com/api/ttp/url/get-logs",
                     headers=headers, json={"data": [{"from": "2024-01-01"}]})
```

## TTP API 端点

| 端点 | 描述 |
|------|------|
| `/api/ttp/url/get-logs` | URL 防护日志 |
| `/api/ttp/attachment/get-logs` | 附件沙箱日志 |
| `/api/ttp/impersonation/get-logs` | 仿冒检测日志 |

## URL 防护动作

| 动作 | 描述 |
|------|------|
| allow | URL 允许通过 |
| block | URL 被阻断（恶意） |
| warn | 点击前向用户发出警告 |
| sandbox | 延迟待沙箱分析 |

## 附件沙箱结果

| 结果 | 严重级别 |
|------|----------|
| safe | INFO |
| suspicious | MEDIUM |
| malicious | CRITICAL |
| sandbox_timeout | HIGH |

## 仿冒类型

| 类型 | 描述 |
|------|------|
| Internal | 员工姓名仿冒 |
| External | 供应商/合作伙伴仿冒 |
| Domain | 相似域名检测 |

### 参考资料

- Mimecast API: https://developer.services.mimecast.com/
- TTP URL Protection: https://developer.services.mimecast.com/docs/threatsintel/1/routes/ttp/url/get-logs/post

# API 参考：使用蜜标实现入侵检测

## Canarytokens.org API

```python
import requests

# 创建 DNS 金丝雀令牌
resp = requests.post("https://canarytokens.org/generate", data={
    "type": "dns",
    "email": "soc@company.com",
    "memo": "生产 DB 蜜标",
    "webhook_url": "https://hooks.slack.com/...",  # 可选
})
token = resp.json()  # {"hostname": "xxx.canarytokens.com", ...}

# 可用令牌类型
# dns, web_image, aws_keys, cloned_web, doc_msword,
# slack_api, svn, sql_server, qr_code
```

## 令牌部署位置

| 类型 | 位置 | 触发方式 |
|------|------|---------|
| AWS 密钥 | `~/.aws/credentials` | 密钥用于 API 调用 |
| DNS | 配置文件、代码 | DNS 解析 |
| Web 图像 | Wiki、文档、共享 | 图像 HTTP 请求 |
| 文档 | 文件共享 | 文档被打开 |
| 数据库 | 用户/配置表 | 记录被查询 |

## Webhook 告警载荷

```json
{
  "manage_url": "https://canarytokens.org/manage?...",
  "memo": "生产蜜标",
  "additional_data": {
    "src_ip": "203.0.113.50",
    "useragent": "..."
  },
  "channel": "DNS",
  "time": "2025-01-15 14:23:00"
}
```

## Thinkst Canary API（企业版）

```python
# 列出已触发的令牌
resp = requests.get("https://console.canary.tools/api/v1/canarytokens/alerts",
    params={"auth_token": "<api_key>"})
```

### 参考资料

- Canarytokens: https://canarytokens.org/
- Thinkst Canary: https://canary.tools/
- 蜜标设置指南: https://zeltser.com/honeytokens-canarytokens-setup/

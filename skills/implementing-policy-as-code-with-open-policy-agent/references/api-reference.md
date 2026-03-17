# API 参考：OPA 策略即代码实施审计

## API 端点
OPA: POST /v1/data/{package}, PUT /v1/policies/{id}, GET /v1/data，Rego 策略语言

## 安装
```bash
pip install requests
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | requests SDK/客户端 |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

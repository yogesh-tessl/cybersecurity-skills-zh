# API 参考：Okta SCIM 配置审计

## API 详情
SCIM 2.0: GET /Users, POST /Users, PATCH /Users/{id}, GET /Groups, schema discovery

## 安装
```bash
pip install requests
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | requests 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

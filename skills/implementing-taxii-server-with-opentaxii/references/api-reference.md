# API 参考：OpenTAXII 服务器配置审计

## API 详情
TAXII 2.1：GET /taxii2/、GET /api/collections、GET /api/collections/{id}/objects

## 安装
```bash
pip install taxii2client requests
```

## 库

| 库 | 用途 |
|---------|-----|
| `taxii2client` | taxii2client 客户端/SDK |
| `requests` | requests 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

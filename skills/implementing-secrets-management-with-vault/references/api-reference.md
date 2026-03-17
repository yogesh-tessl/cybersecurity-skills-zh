# API 参考：HashiCorp Vault 密钥管理审计

## API 详情
hvac.Client(url, token): read_secret(), write_secret(), sys.list_auth_methods(), seal_status

## 安装
```bash
pip install hvac
```

## 库

| 库 | 用途 |
|---------|-----|
| `hvac` | hvac 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

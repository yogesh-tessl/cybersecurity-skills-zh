# API 参考：STIX/TAXII Feed 集成审计

## API 详情
taxii2client.Server()、Collection.get_objects()、stix2.parse()、指标提取

## 安装
```bash
pip install stix2 taxii2client
```

## 库

| 库 | 用途 |
|---------|-----|
| `stix2` | stix2 客户端/SDK |
| `taxii2client` | taxii2client 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

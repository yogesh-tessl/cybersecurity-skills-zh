# API 参考：Cartography 云资产清单代理

## API 详情
neo4j driver, cartography --neo4j-uri, AWS resource mapping, relationship graphing

## 安装
```bash
pip install boto3 subprocess
```

## 库

| 库 | 用途 |
|---------|-----|
| `boto3` | boto3 |
| `subprocess` | subprocess |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

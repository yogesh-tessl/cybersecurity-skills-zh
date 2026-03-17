# API 参考：Rapid7 InsightVM 扫描配置审计

## API 端点
InsightVM API：GET /api/3/sites，GET /api/3/scans，GET /api/3/vulnerabilities，Scan Engines

## 安装
```bash
pip install requests
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求客户端 |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

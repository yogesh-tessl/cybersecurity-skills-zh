# API 参考：补丁管理工作流自动化

## API 端点
Tenable：GET /scans，Qualys：GET /api/2.0/fo/scan/，WSUS PowerShell，补丁合规性跟踪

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

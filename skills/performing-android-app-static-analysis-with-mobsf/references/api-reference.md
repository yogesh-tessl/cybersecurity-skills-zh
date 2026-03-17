# API 参考：MobSF Android 静态分析代理

## API 详情
MobSF API：POST /api/v1/upload、POST /api/v1/scan、GET /api/v1/report_json，使用 API 密钥认证

## 安装
```bash
pip install requests
```

## 依赖库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求 |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

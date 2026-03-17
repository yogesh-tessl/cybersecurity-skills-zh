# API 参考：Proofpoint 邮件安全网关审计

## API 端点
Proofpoint TAP API v2：GET /v2/siem/clicks/blocked，GET /v2/siem/messages/delivered

## 安装

```bash
pip install requests hmac
```

## 依赖库

| 库 | 用途 |
|----|------|
| `requests` | HTTP 请求客户端 |
| `hmac` | HMAC 签名客户端 |

## 认证方式

| 方式 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式

```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

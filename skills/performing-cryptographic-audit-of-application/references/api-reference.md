# API 参考：应用程序密码学审计 Agent

## API 详情
TLS 版本检查、密码套件审计、证书验证、密钥强度分析

## 安装
```bash
pip install cryptography ssl
```

## 库

| 库 | 用途 |
|----|------|
| `cryptography` | 密码学操作 |
| `ssl` | SSL/TLS 操作 |

## 认证

| 方法 | 头部 |
|------|------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

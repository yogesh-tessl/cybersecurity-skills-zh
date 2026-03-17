# API 参考：品牌仿冒监控 Agent

## API 详情
证书透明度日志、域名错字抢注、WHOIS 查询、DNS 监控

## 安装
```bash
pip install requests dns.resolver
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求 |
| `dns.resolver` | DNS 解析 |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer 令牌 | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

# API 参考：PCI DSS 合规控制审计

## API 端点
要求：网络分段、加密、访问控制、日志记录、漏洞管理

## 安装
```bash
pip install requests jinja2
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求客户端 |
| `jinja2` | 报告模板渲染 |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

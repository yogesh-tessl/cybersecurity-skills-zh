# API 参考：CSP 绕过测试 Agent

## API 详情
Content-Security-Policy 头解析、指令分析、绕过向量、nonce 检测

## 安装
```bash
pip install requests re
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求 |
| `re` | 正则表达式 |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer 令牌 | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

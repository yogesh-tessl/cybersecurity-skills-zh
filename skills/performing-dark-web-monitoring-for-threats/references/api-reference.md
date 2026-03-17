# API 参考：暗网威胁监控 Agent

## API 详情
Tor SOCKS 代理、粘贴站点监控、凭据泄露检测、品牌提及跟踪

## 安装
```bash
pip install requests
```

## 库

| 库 | 用途 |
|---------|-----|
| `requests` | HTTP 请求 |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer 令牌 | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```

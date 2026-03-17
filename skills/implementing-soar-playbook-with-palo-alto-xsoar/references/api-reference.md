# API 参考：Cortex XSOAR 剧本审计

## API 详情
XSOAR：POST /incident、POST /entry/execute/playbook、GET /playbook/search、集成健康检查

## 安装
```bash
pip install requests
```

## 依赖库

| 库 | 用途 |
|----|------|
| `requests` | requests 客户端/SDK |

## 认证

| 方法 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

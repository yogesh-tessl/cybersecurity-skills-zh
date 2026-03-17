# API 参考：Velociraptor IR 采集审计

## API 详情
Velociraptor API：POST /api/v1/CreateFlow，GET /api/v1/GetFlowResults，VQL 查询

## 安装
```bash
pip install requests subprocess
```

## 库

| 库 | 用途 |
|----|------|
| `requests` | HTTP 客户端/SDK |
| `subprocess` | 子进程客户端/SDK |

## 认证

| 方法 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

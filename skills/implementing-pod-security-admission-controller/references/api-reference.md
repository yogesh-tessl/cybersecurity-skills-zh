# API 参考：Kubernetes Pod Security Admission 审计

## API 端点
CoreV1Api：list_namespace()，label：pod-security.kubernetes.io/enforce，baseline/restricted

## 安装
```bash
pip install kubernetes
```

## 库

| 库 | 用途 |
|---------|-----|
| `kubernetes` | Kubernetes Python 客户端 |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

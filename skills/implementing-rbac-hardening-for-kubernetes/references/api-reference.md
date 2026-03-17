# API 参考：Kubernetes RBAC 加固审计

## API 详情
RbacAuthorizationV1Api：list_cluster_role、list_cluster_role_binding、通配符动词检测

## 安装
```bash
pip install kubernetes
```

## 库

| 库 | 用途 |
|---------|-----|
| `kubernetes` | Kubernetes 客户端/SDK |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

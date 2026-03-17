# API 参考：Kubernetes RBAC 配置审计

## API 端点
RbacAuthorizationV1Api: list_cluster_role_binding, list_namespaced_role_binding, list_cluster_role

## 安装
```bash
pip install kubernetes
```

## 库

| 库 | 用途 |
|---------|-----|
| `kubernetes` | Kubernetes SDK/客户端 |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

# API 参考：Kubernetes RBAC 审计

## Python Kubernetes 客户端
```python
from kubernetes import client, config
config.load_kube_config()
rbac = client.RbacAuthorizationV1Api()
core = client.CoreV1Api()
```

## RBAC API 调用
| 方法 | 描述 |
|--------|-------------|
| `rbac.list_cluster_role()` | 列出所有 ClusterRole |
| `rbac.list_cluster_role_binding()` | 列出所有 ClusterRoleBinding |
| `rbac.list_namespaced_role(ns)` | 列出命名空间中的 Role |
| `rbac.list_namespaced_role_binding(ns)` | 列出命名空间中的 RoleBinding |

## ClusterRole 规则结构
```python
role.rules[0].verbs       # ["get", "list", "watch"]
role.rules[0].resources   # ["pods", "secrets"]
role.rules[0].api_groups  # ["", "apps"]
```

## 危险的 RBAC 权限
| 权限 | 风险 |
|------------|------|
| `* / *`（所有动词、所有资源） | 完整集群管理员权限 |
| `create` on `pods/exec` | 远程代码执行 |
| `get` on `secrets` | 凭据窃取 |
| `bind` on `clusterroles` | 权限提升 |
| `impersonate` on users | 身份伪装 |
| `escalate` on roles | 自我权限提升 |

## 主体类型
| 类型 | 描述 |
|------|-------------|
| User | 人类用户身份 |
| Group | 用户组（如 system:authenticated） |
| ServiceAccount | Pod 身份 |

## 高风险用户组
| 用户组 | 风险 |
|-------|------|
| `system:unauthenticated` | 匿名访问 |
| `system:authenticated` | 任意已认证用户 |
| `system:masters` | 完整集群管理员权限 |

## kubectl RBAC 命令
```bash
kubectl auth can-i --list
kubectl get clusterrolebindings -o json
kubectl auth can-i create pods --as=system:serviceaccount:default:default
```

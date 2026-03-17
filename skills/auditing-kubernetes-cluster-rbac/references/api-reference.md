# API 参考：审计 Kubernetes 集群 RBAC

## kubernetes（Python 客户端）

### 配置

```python
from kubernetes import client, config

config.load_kube_config()  # 从 ~/.kube/config 加载
# 或
config.load_incluster_config()  # 在 Pod 内运行时
```

### 列出 ClusterRoles

```python
rbac = client.RbacAuthorizationV1Api()
roles = rbac.list_cluster_role()
for role in roles.items:
    print(role.metadata.name)
    for rule in role.rules or []:
        print(f"  动词={rule.verbs} 资源={rule.resources}")
```

### 列出 ClusterRoleBindings

```python
bindings = rbac.list_cluster_role_binding()
for b in bindings.items:
    print(b.metadata.name, "->", b.role_ref.name)
    for s in b.subjects or []:
        print(f"  {s.kind}: {s.name}")
```

### 列出 Pods（安全上下文）

```python
v1 = client.CoreV1Api()
pods = v1.list_pod_for_all_namespaces()
for pod in pods.items:
    for c in pod.spec.containers:
        sc = c.security_context
        if sc and sc.privileged:
            print(f"特权容器: {pod.metadata.namespace}/{pod.metadata.name}")
```

## 关键 RBAC 资源

| 资源 | API | 描述 |
|----------|-----|-------------|
| ClusterRole | `rbac.list_cluster_role()` | 集群范围权限定义 |
| ClusterRoleBinding | `rbac.list_cluster_role_binding()` | 在集群范围内将角色绑定到主体 |
| Role | `rbac.list_namespaced_role(ns)` | 命名空间范围权限 |
| RoleBinding | `rbac.list_namespaced_role_binding(ns)` | 命名空间范围绑定 |
| ServiceAccount | `v1.list_service_account_for_all_namespaces()` | Pod 身份 |

## 需检测的危险 RBAC 模式

| 模式 | 风险 |
|---------|------|
| `verbs: ["*"], resources: ["*"]` | 等效于 cluster-admin |
| `resources: ["secrets"], verbs: ["get"]` | 可读取所有 secrets |
| `resources: ["pods/exec"]` | 可 exec 进入容器 |
| `subjects: system:authenticated` | 所有用户获得此角色 |
| `automountServiceAccountToken: true` | 令牌在 Pod 中可用 |

### 参考资料

- kubernetes Python 客户端: https://pypi.org/project/kubernetes/
- K8s RBAC 文档: https://kubernetes.io/docs/reference/access-authn-authz/rbac/
- KubiScan: https://github.com/cyberark/KubiScan

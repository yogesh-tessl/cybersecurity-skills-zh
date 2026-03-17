# API 参考：云上 Kubernetes 安全加固

## kubernetes Python 客户端

### 安装
```bash
pip install kubernetes
```

### 配置
```python
from kubernetes import client, config
config.load_kube_config(context="my-cluster")
```

### 核心 API（v1）
```python
v1 = client.CoreV1Api()
```
| 方法 | 描述 |
|------|------|
| `list_namespace()` | 列出所有带标签的命名空间 |
| `list_pod_for_all_namespaces()` | 列出跨命名空间的所有 Pod |
| `read_namespaced_service_account()` | 获取服务账户详情 |
| `create_namespace()` | 创建带 PSA 标签的命名空间 |

### RBAC API
```python
rbac = client.RbacAuthorizationV1Api()
```
| 方法 | 描述 |
|------|------|
| `list_cluster_role_binding()` | 列出所有 ClusterRoleBindings |
| `list_cluster_role()` | 列出所有 ClusterRoles |
| `list_namespaced_role_binding()` | 列出命名空间中的 RoleBindings |
| `list_namespaced_role()` | 列出命名空间中的 Roles |

### 网络 API
```python
net = client.NetworkingV1Api()
```
| 方法 | 描述 |
|------|------|
| `list_namespaced_network_policy()` | 列出命名空间中的网络策略 |
| `create_namespaced_network_policy()` | 创建网络策略 |

### Pod 安全上下文字段
| 字段 | 描述 |
|------|------|
| `privileged` | 以特权模式运行容器 |
| `run_as_user` | 容器运行的 UID |
| `run_as_non_root` | 要求使用非 root UID |
| `read_only_root_filesystem` | 以只读方式挂载根文件系统 |
| `allow_privilege_escalation` | 允许 setuid/capabilities |
| `capabilities.drop` | 要删除的 Linux capabilities |
| `seccomp_profile.type` | Seccomp 配置文件（RuntimeDefault） |

### Pod 安全准入标签
| 标签 | 取值 |
|------|------|
| `pod-security.kubernetes.io/enforce` | privileged、baseline、restricted |
| `pod-security.kubernetes.io/audit` | privileged、baseline、restricted |
| `pod-security.kubernetes.io/warn` | privileged、baseline、restricted |

## 参考资料
- kubernetes-client/python: https://github.com/kubernetes-client/python
- Pod 安全标准: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- 网络策略: https://kubernetes.io/docs/concepts/services-networking/network-policies/

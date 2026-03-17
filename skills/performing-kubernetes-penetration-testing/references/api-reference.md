# API 参考 — 执行 Kubernetes 渗透测试

## 使用的库
- **subprocess**：执行 kubectl 命令进行集群侦察和测试
- **json**：解析 Kubernetes API JSON 输出

## CLI 接口
```
python agent.py recon
python agent.py sa-perms [--namespace default]
python agent.py dashboards
python agent.py escape [--namespace default]
```

## 核心函数

### `enumerate_cluster_info()` — 集群侦察
收集：K8s 版本、节点信息（操作系统、kubelet）、命名空间、带类型/端口的服务。

### `test_service_account_permissions(namespace)` — RBAC 权限测试
通过 `kubectl auth can-i` 测试 8 项权限：
获取 Pod、列出/获取密钥、创建 Pod、exec 进入 Pod、获取节点、列出命名空间、创建 clusterroles。

### `scan_exposed_dashboards()` — 查找管理界面
搜索：dashboard、grafana、prometheus、kibana、jaeger、argocd、rancher、lens。
将 LoadBalancer/NodePort 类型服务标记为外部可访问。

### `check_pod_escape_vectors(namespace)` — 容器逃逸分析
检测：特权模式、CAP_SYS_ADMIN/SYS_PTRACE、hostPath 挂载（/、/etc、docker.sock、/proc、/sys）、hostPID 命名空间、hostNetwork。

## 危险权限（严重）
- `list secrets` / `get secrets --all-namespaces`
- `create pods`（Pod 创建可用于提权）
- `create pods/exec`（远程代码执行）
- `create clusterroles`（RBAC 提权）

## 依赖
系统：具有集群访问权限的 kubectl
无需 Python 包。

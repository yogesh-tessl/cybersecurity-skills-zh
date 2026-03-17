# API 参考 — 使用 kube-bench 执行 Kubernetes CIS Benchmark

## 使用的库
- **subprocess**：执行 kube-bench、kubectl 命令
- **json**：解析 kube-bench JSON 输出和 kubectl 资源数据

## CLI 接口
```
python agent.py bench [--target master|node|etcd|policies] [--benchmark cis-1.8]
python agent.py pods [--namespace default]
python agent.py rbac
python agent.py netpol [--namespace default]
```

## 核心函数

### `run_kube_bench(target, benchmark)` — 执行 CIS Benchmark 扫描
以 JSON 格式运行 kube-bench。返回通过/失败/警告/信息汇总和合规百分比。
目标：master、controlplane、node、etcd、policies。

### `check_pod_security(namespace)` — 审计 Pod 安全上下文
检查：特权容器、root 用户、可写根文件系统、危险能力（SYS_ADMIN、NET_ADMIN、ALL）、权限提升。

### `check_rbac_config()` — 审计集群 RBAC
检测通配符权限（`*` 动词对 `*` 资源）、Pod 创建权限，以及绑定到服务账户/用户的 cluster-admin。

### `check_network_policies(namespace)` — 验证网络分段
标记没有 NetworkPolicy 的命名空间。列出策略覆盖详情。

## 检测到的 Pod 安全问题
| 问题 | 描述 |
|-------|-------------|
| PRIVILEGED_CONTAINER | 容器以特权模式运行 |
| RUNS_AS_ROOT | 未设置 runAsNonRoot 约束 |
| WRITABLE_ROOT_FS | 未设置 readOnlyRootFilesystem |
| DANGEROUS_CAPABILITIES | 已添加 SYS_ADMIN/NET_ADMIN/ALL |
| PRIVILEGE_ESCALATION_ALLOWED | allowPrivilegeEscalation 未设置为 false |

## 依赖
系统：kube-bench（Aqua Security）、具有集群访问权限的 kubectl
无需 Python 包。

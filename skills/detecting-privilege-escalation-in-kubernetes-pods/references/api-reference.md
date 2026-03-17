# API 参考：检测 Kubernetes Pod 中的权限提升

## 安全上下文检查

| 检查项 | 风险 | 描述 |
|--------|------|------|
| privileged: true | 严重 | 完整主机访问 |
| allowPrivilegeEscalation | 高 | setuid 提升 |
| runAsUser: 0 | 高 | 以 root 身份运行 |
| hostPID: true | 严重 | 主机 PID 命名空间 |
| hostNetwork: true | 高 | 主机网络访问 |

## 危险能力

| 能力 | 风险 |
|------|------|
| SYS_ADMIN | 容器逃逸 |
| SYS_PTRACE | 进程调试 |
| SYS_MODULE | 内核模块加载 |
| NET_ADMIN | 网络操纵 |

## kubectl 审计命令

```bash
kubectl get pods -A -o json | jq '.items[] | select(.spec.containers[].securityContext.privileged==true)'
kubectl auth can-i --list --as=system:serviceaccount:ns:sa
```

## Pod 安全标准

```yaml
apiVersion: v1
kind: Namespace
metadata:
  labels:
    pod-security.kubernetes.io/enforce: restricted
```

## Falco 规则

```yaml
- rule: Pod with Privileged Container
  condition: kevt and kcreate and container.privileged=true
  priority: CRITICAL
```

## CLI 用法

```bash
python agent.py --namespace default
python agent.py --json-file pods.json
```

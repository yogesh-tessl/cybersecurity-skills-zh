# API 参考：执行容器逃逸检测

## kubernetes Python 客户端

```python
from kubernetes import client, config

config.load_kube_config()  # 或 config.load_incluster_config()
v1 = client.CoreV1Api()

pods = v1.list_pod_for_all_namespaces()
for pod in pods.items:
    spec = pod.spec
    # 检查宿主机命名空间共享
    print(spec.host_pid, spec.host_network, spec.host_ipc)
    for c in spec.containers:
        sc = c.security_context
        if sc:
            print(sc.privileged, sc.capabilities, sc.run_as_user)
    for vol in spec.volumes or []:
        if vol.host_path:
            print(vol.host_path.path)
```

## 容器逃逸向量

| 向量 | 字段 | 严重程度 |
|--------|-------|----------|
| 特权模式 | `securityContext.privileged` | 严重 |
| SYS_ADMIN 能力 | `capabilities.add` | 严重 |
| Docker socket | `hostPath: /var/run/docker.sock` | 严重 |
| 宿主机 PID 命名空间 | `hostPID: true` | 高危 |
| 宿主机网络 | `hostNetwork: true` | 高危 |
| 可写 / 挂载 | `hostPath: /` | 严重 |
| 以 root 运行 | `runAsUser: 0` | 中危 |

## 危险 Linux 能力

```
SYS_ADMIN, SYS_PTRACE, SYS_RAWIO, SYS_MODULE,
DAC_READ_SEARCH, NET_ADMIN, NET_RAW
```

### 参考资料

- kubernetes Python 客户端：https://github.com/kubernetes-client/python
- Pod 安全标准：https://kubernetes.io/docs/concepts/security/pod-security-standards/
- 容器逃逸：https://blog.trailofbits.com/2019/07/19/understanding-docker-container-escapes/

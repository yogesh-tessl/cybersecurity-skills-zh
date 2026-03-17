# API 参考：Cilium Tetragon 运行时安全

## TracingPolicy CRD

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: monitor-sensitive-files
spec:
  kprobes:
    - call: fd_install
      args:
        - index: 1
          type: file
      selectors:
        - matchArgs:
            - index: 1
              operator: Prefix
              values: ["/etc/shadow", "/etc/passwd"]
```

## Tetra CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `tetra status` | Tetragon 健康状态 |
| `tetra getevents` | 流式传输事件 |
| `tetra tracingpolicy list` | 列出策略 |

## 事件类型

| 类型 | 描述 |
|------|-------------|
| `process_exec` | 进程执行 |
| `process_exit` | 进程终止 |
| `process_kprobe` | 内核探针触发 |

## 关键库

| 库 | 用途 |
|---------|-----|
| `kubernetes` | K8s API 客户端 |
| `subprocess` | kubectl/tetra CLI |
| `grpc` | Tetragon gRPC API |

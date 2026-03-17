# 标准参考 - Kubernetes Pod 安全标准

## Kubernetes Pod 安全标准（PSS）v1.31

### Privileged 配置文件
- 不应用任何限制
- 适用于：kube-system、监控代理、CNI 插件、存储驱动

### Baseline 配置文件控制
| 控制 | 策略 |
|---------|--------|
| HostProcess | 必须为 false |
| 主机命名空间 | hostNetwork、hostPID、hostIPC 必须为 false |
| 特权容器 | 必须为 false |
| 能力 | 不能添加以下之外的能力：AUDIT_WRITE、CHOWN、DAC_OVERRIDE、FOWNER、FSETID、KILL、MKNOD、NET_BIND_SERVICE、SETFCAP、SETGID、SETPCAP、SETUID、SYS_CHROOT |
| HostPath 卷 | 不得使用 |
| 主机端口 | 不得定义 hostPort |
| AppArmor | 不得设置为 unconfined |
| SELinux | type 必须为 container_t、container_init_t 或 container_kvm_t；不得设置 user/role |
| /proc 挂载类型 | 必须为 Default |
| Seccomp | 不得设置为 Unconfined |
| Sysctls | 必须只使用安全的 sysctl |

### Restricted 配置文件控制（在 Baseline 之上）
| 控制 | 策略 |
|---------|--------|
| 卷类型 | 仅限：configMap、csi、downwardAPI、emptyDir、ephemeral、persistentVolumeClaim、projected、secret |
| 权限提升 | allowPrivilegeEscalation 必须为 false |
| 以非 root 运行 | runAsNonRoot 必须为 true |
| 以非 root 用户运行 | runAsUser 必须为非零值 |
| Seccomp | 必须为 RuntimeDefault 或 Localhost |
| 能力 | 必须丢弃 ALL；只可添加 NET_BIND_SERVICE |

## CIS Kubernetes Benchmark v1.8

### 第 5 节：策略
- 5.1：RBAC 和服务账户
- 5.2：Pod 安全标准
  - 5.2.1：确保 PSA 未在非系统命名空间设置为 Privileged
  - 5.2.2：最小化特权容器的准入
  - 5.2.3：最小化共享主机进程 ID 命名空间的容器准入
  - 5.2.4：最小化共享主机 IPC 命名空间的容器准入
  - 5.2.5：最小化共享主机网络命名空间的容器准入
  - 5.2.6：最小化允许权限提升的容器准入
  - 5.2.7：最小化 root 容器准入
  - 5.2.8：最小化具有 NET_RAW 能力的容器准入
  - 5.2.9：最小化具有额外能力的容器准入
  - 5.2.10：最小化已分配能力的容器准入
  - 5.2.11：最小化 HostProcess 的准入
  - 5.2.12：最小化 HostPath 卷的准入
  - 5.2.13：最小化具有无限制 Seccomp 配置文件的容器准入

## NSA/CISA Kubernetes 加固指南

### Pod 安全建议
- 在生产命名空间使用 enforce 模式的 PSA
- 将 restricted 配置文件设为所有非系统命名空间的默认值
- 要求所有 Pod 使用 seccomp 配置文件
- 在所有工作负载命名空间阻止特权容器
- 要求所有容器以非 root 用户运行
- 丢弃所有能力，仅在需要时添加 NET_BIND_SERVICE

## 容器的 MITRE ATT&CK

### Restricted 配置文件阻止的技术
| 技术 | PSS 控制 |
|-----------|------------|
| T1611 - 逃逸至主机 | 阻止 privileged、hostPID、hostNetwork |
| T1610 - 部署容器 | 阻止特权容器 |
| T1053 - 计划任务 | 阻止主机命名空间访问 |
| T1548 - 滥用提升控制机制 | 阻止 allowPrivilegeEscalation |

# 标准 - Pod 安全准入控制器

## Kubernetes Pod 安全标准

| 配置文件 | 强制执行的控制 |
|---------|------------------|
| Baseline | 无特权、无 hostPID/IPC/网络、无 hostPort、限制卷、无 procMount、限制 seccomp、限制能力 |
| Restricted | 所有 Baseline + 非 root、丢弃所有能力、需要 seccomp、限制卷类型、不允许权限提升 |

## CIS Kubernetes Benchmark v1.8
- 5.2.1：确保不使用特权容器
- 5.2.2-5.2.4：确保禁用主机命名空间共享
- 5.2.5：确保不允许权限提升
- 5.2.6：确保不准入 root 容器
- 5.2.7：确保已设置 seccomp 配置文件
- 5.7.3：将安全上下文应用于 Pod

## NIST SP 800-190
- 第 4.3 节：容器运行时安全
- 第 5.4 节：准入控制强制执行

## NSA/CISA Kubernetes 加固指南 v1.2
- 第 1 节：Pod 安全 - 使用 Pod 安全标准

## 合规映射
- PCI DSS v4.0 要求 2.2：配置标准
- SOC 2 CC6.1：逻辑访问控制
- HIPAA 164.312(a)(1)：访问控制

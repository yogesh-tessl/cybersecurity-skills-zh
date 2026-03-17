# 标准参考 - 容器逃逸检测

## MITRE ATT&CK 容器矩阵

### T1611 - 逃逸到主机（Escape to Host）
- **战术**：权限提升
- **描述**：对手可能逃脱容器隔离并获得主机访问权限
- **子技术**：特权容器、nsenter、cgroup 逃逸、内核漏洞利用
- **检测**：监控命名空间操控、敏感路径访问、权限变更

### T1610 - 部署容器
- **战术**：执行
- **描述**：通过容器内的 Docker socket 访问部署新容器

### T1068 - 利用漏洞进行权限提升
- **战术**：权限提升
- **描述**：利用内核漏洞进行容器逃逸（Dirty Pipe、runc CVE）

### T1548 - 滥用提权控制机制
- **子技术**：T1548.004 - 带提示的提升执行
- **描述**：滥用 CAP_SYS_ADMIN 等 Linux capabilities 进行逃逸

## 已知容器逃逸 CVE

| CVE | 组件 | 描述 | CVSS |
|-----|-----------|-------------|------|
| CVE-2024-21626 | runc | 通过 /proc/self/fd 泄漏的工作目录逃逸 | 8.6 |
| CVE-2022-0185 | Linux kernel | fsconfig 堆溢出，命名空间逃逸 | 8.4 |
| CVE-2022-0847 | Linux kernel | Dirty Pipe - 任意文件覆写 | 7.8 |
| CVE-2021-22555 | Linux kernel | Netfilter 堆越界，容器逃逸 | 7.8 |
| CVE-2020-15257 | containerd | 抽象 socket 命名空间逃逸 | 5.2 |
| CVE-2019-5736 | runc | 二进制覆写，主机代码执行 | 8.6 |

## NIST SP 800-190 - 应用容器安全指南

### 容器运行时安全
- 监控容器中的异常行为
- 检测访问主机命名空间的尝试
- 对从容器加载内核模块发出告警
- 使用 seccomp 实现系统调用过滤

## 逃逸所需的 Linux Capabilities

| Capability | 逃逸风险 | 描述 |
|-----------|------------|-------------|
| CAP_SYS_ADMIN | 严重 | 挂载文件系统，命名空间操控 |
| CAP_SYS_PTRACE | 严重 | ptrace 进程，检查内存 |
| CAP_NET_ADMIN | 高 | 网络命名空间操控 |
| CAP_SYS_MODULE | 严重 | 加载内核模块 |
| CAP_SYS_RAWIO | 高 | 原始 I/O 访问，iopl/ioperm |
| CAP_DAC_OVERRIDE | 高 | 绕过文件读/写权限 |
| CAP_DAC_READ_SEARCH | 中 | 绕过文件读取权限 |
| CAP_MKNOD | 中 | 创建设备文件 |

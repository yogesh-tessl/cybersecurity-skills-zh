# 容器逃逸（Container Escape）检测评估模板

## 环境信息

| 字段 | 值 |
|-------|-------|
| 集群名称 | |
| 容器运行时 | Docker / containerd / CRI-O |
| 内核版本 | |
| 运行时检测工具 | Falco / Sysdig / Tetragon |
| 评估日期 | |

## 逃逸面清单

| 容器 | 是否特权 | 能力（Capabilities） | 宿主机命名空间 | Docker Socket | 风险评分 |
|-----------|-----------|-------------|---------|--------------|------------|
| | | | | | /10 |

## 已部署检测规则

| 规则 | 工具 | 检测内容 | 状态 |
|------|------|---------|--------|
| 命名空间操控 | Falco | 容器内的 setns/unshare 调用 | |
| Docker Socket 访问 | Falco | /var/run/docker.sock 读写 | |
| 内核模块加载 | Falco | 容器内的 modprobe/insmod 调用 | |
| 敏感 proc 访问 | Falco | /proc/sysrq-trigger, /proc/kcore | |
| Cgroup 逃逸 | Falco | release_agent 写入 | |
| 挂载操作 | auditd | mount/umount2 系统调用 | |
| 二进制替换 | FIM | runc/containerd 二进制变更 | |

## 发现

| 优先级 | 容器 | 风险因素 | 评分 | 修复建议 |
|----------|-----------|------------|-------|-------------|
| P1 | | | | |
| P2 | | | | |

## 修复跟踪

| 发现 | 所需操作 | 负责人 | 状态 | 已验证 |
|---------|----------------|-------|--------|----------|
| | | | | |

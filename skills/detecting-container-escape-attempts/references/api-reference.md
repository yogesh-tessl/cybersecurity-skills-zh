# API 参考：检测容器逃逸尝试

## 常见逃逸向量（MITRE ATT&CK）

| 向量 | 技术 | MITRE ID |
|------|------|----------|
| 特权容器 | 挂载主机 FS，加载模块 | T1611 |
| Docker socket 挂载 | 创建特权容器 | T1610 |
| 内核漏洞利用 | CVE-2022-0185, Dirty Pipe | T1068 |
| 能力滥用 | SYS_ADMIN, SYS_PTRACE | T1548 |
| 敏感挂载 | /proc/sysrq-trigger, cgroup release_agent | T1611 |
| 命名空间逃逸 | nsenter, unshare | T1611 |

## Docker CLI 检查

```bash
# 检查容器是否为特权模式
docker inspect --format='{{.HostConfig.Privileged}}' <container>

# 检查已添加的能力
docker inspect --format='{{.HostConfig.CapAdd}}' <container>

# 检查 PID 命名空间模式
docker inspect --format='{{.HostConfig.PidMode}}' <container>

# 检查卷挂载
docker inspect --format='{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' <container>
```

## Falco JSON 告警格式

```json
{
  "time": "2024-01-15T10:30:00.000Z",
  "rule": "Container Escape via Privileged Mode",
  "priority": "Critical",
  "output": "Container escape attempt...",
  "output_fields": {
    "container.name": "attacker-pod",
    "container.image.repository": "alpine",
    "proc.cmdline": "nsenter -t 1 -m -u -i -n"
  },
  "tags": ["container", "escape", "T1611"]
}
```

## 用于逃逸检测的 Linux 审计规则

```bash
# /etc/audit/rules.d/container-escape.rules
-a always,exit -F arch=b64 -S setns -S unshare -k container_escape
-a always,exit -F arch=b64 -S mount -S umount2 -k container_mount
-a always,exit -F arch=b64 -S init_module -S finit_module -k kernel_module
-w /var/run/docker.sock -p rwxa -k docker_socket
```

## 危险的 Linux 能力

| 能力 | 逃逸风险 |
|------|---------|
| CAP_SYS_ADMIN | 挂载文件系统，管理 cgroup |
| CAP_SYS_PTRACE | 跟踪/调试任意进程 |
| CAP_NET_ADMIN | 网络命名空间操纵 |
| CAP_SYS_MODULE | 加载/卸载内核模块 |
| CAP_DAC_READ_SEARCH | 绕过文件读取权限 |

## CLI 用法

```bash
python agent.py --falco-log /var/log/falco/events.json
python agent.py --audit-log /var/log/audit/audit.log
python agent.py --check-containers
python agent.py --container-id abc123
```

# API 参考：分析 Linux 审计日志以检测入侵

## 审计日志位置
```
/var/log/audit/audit.log
```

## ausearch CLI
```bash
# 按 key 搜索
ausearch -k file_access

# 按消息类型搜索
ausearch -m EXECVE

# 仅显示失败事件
ausearch --success no

# 按用户搜索
ausearch -ua 1000

# CSV 输出用于 Python 处理
ausearch --format csv > audit_events.csv

# 按时间范围搜索
ausearch --start today --end now
ausearch --start 01/15/2025 00:00:00 --end 01/16/2025 00:00:00
```

## aureport CLI
```bash
# 摘要报告
aureport --summary

# 认证报告
aureport -au

# 失败事件报告
aureport --failed

# 可执行文件报告
aureport -x

# 文件访问报告
aureport -f

# 异常报告
aureport --anomaly
```

## 审计规则（auditctl）
```bash
# 监控敏感文件
auditctl -w /etc/passwd -p rwxa -k passwd_access
auditctl -w /etc/shadow -p rwxa -k shadow_access
auditctl -w /etc/sudoers -p rwxa -k sudoers_access

# 监控权限提升
auditctl -a always,exit -F arch=b64 -S execve -F euid=0 -F uid!=0 -k priv_esc

# 监控内核模块加载
auditctl -a always,exit -F arch=b64 -S init_module -S finit_module -k modules

# 监控网络连接
auditctl -a always,exit -F arch=b64 -S connect -k network_connect
```

## 审计日志字段
| 字段 | 描述 |
|-------|------------|
| type | 事件类型（SYSCALL、PATH、EXECVE、USER_CMD） |
| msg | audit(时间戳:事件ID) |
| syscall | 系统调用编号 |
| uid/euid | 用户 ID / 有效 UID |
| comm | 命令名称 |
| exe | 可执行文件路径 |
| key | 审计规则 key |
| success | yes/no |
| name | 文件路径（PATH 记录中） |

## 可疑系统调用
| 系统调用 | 关注点 |
|---------|---------|
| execve | 程序执行 |
| ptrace | 进程调试/注入 |
| init_module | 内核 rootkit 加载 |
| connect | 出站连接 |
| setuid | 权限变更 |
| open_by_handle_at | 容器逃逸（container escape） |

# Linux 持久化机制检测 API 参考

## Crontab 检查命令

```bash
# 列出当前用户 crontab
crontab -l

# 列出特定用户 crontab（需要 root 权限）
crontab -l -u username

# 列出所有系统 cron 任务
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/ /etc/cron.weekly/ /etc/cron.monthly/
cat /etc/crontab

# 查找最近修改的 cron 文件
find /var/spool/cron/ /etc/cron* -mtime -7 -type f 2>/dev/null
```

## Systemd 单元审计命令

```bash
# 列出所有已启用的服务
systemctl list-unit-files --type=service --state=enabled

# 列出所有活动计时器
systemctl list-timers --all

# 显示服务详情
systemctl cat suspicious.service

# 查找非包管理器托管的单元文件
find /etc/systemd/system/ -name '*.service' -exec sh -c \
  'dpkg -S "$1" 2>/dev/null || echo "UNMANAGED: $1"' _ {} \;

# 检查用户级 systemd 单元
find /home -path '*/.config/systemd/user/*.service' 2>/dev/null
```

## LD_PRELOAD 检测

```bash
# 检查 ld.so.preload 文件
cat /etc/ld.so.preload 2>/dev/null

# 检查环境变量中的 LD_PRELOAD
env | grep LD_PRELOAD
cat /proc/*/environ 2>/dev/null | tr '\0' '\n' | grep LD_PRELOAD

# 检查运行进程中注入的库
for pid in /proc/[0-9]*; do
  grep -l LD_PRELOAD "$pid/environ" 2>/dev/null && echo "PID: $(basename $pid)"
done
```

## 持久化监控的 Auditd 规则

```bash
# 监控 crontab 修改
-w /etc/crontab -p wa -k cron_modification
-w /etc/cron.d/ -p wa -k cron_modification
-w /var/spool/cron/ -p wa -k cron_modification

# 监控 systemd 单元变更
-w /etc/systemd/system/ -p wa -k systemd_modification

# 监控 ld.so.preload
-w /etc/ld.so.preload -p wa -k ld_preload_modification

# 监控 Shell 配置文件
-w /etc/profile -p wa -k profile_modification
-w /etc/profile.d/ -p wa -k profile_modification

# 监控 authorized_keys
-w /root/.ssh/authorized_keys -p wa -k ssh_key_modification

# 搜索持久化事件的审计日志
ausearch -k cron_modification --start today
ausearch -k systemd_modification -i
```

## SSH Authorized Keys 审计

```bash
# 查找所有 authorized_keys 文件
find / -name authorized_keys -type f 2>/dev/null

# 检查密钥中的命令限制
grep 'command=' /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys 2>/dev/null
```

## MITRE ATT&CK 技术

| 技术 | ID | 持久化向量 |
|------|----|-----------|
| Scheduled Task/Job: Cron | T1053.003 | Crontab 条目 |
| Create/Modify System Process: Systemd | T1543.002 | Systemd 单元 |
| Hijack Execution Flow: LD_PRELOAD | T1574.006 | 共享库注入 |
| Event Triggered Execution: Unix Shell | T1546.004 | .bashrc/.profile |
| Account Manipulation: SSH Keys | T1098.004 | authorized_keys |

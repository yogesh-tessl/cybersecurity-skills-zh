# API 参考：Linux 取证制品分析工具

## 关键制品位置

| 制品 | 路径 | 描述 |
|----------|------|-------------|
| 认证日志 | `/var/log/auth.log`（Debian）`/var/log/secure`（RHEL） | 认证事件 |
| 登录历史 | `/var/log/wtmp` | 成功登录（二进制格式，使用 `last` 读取） |
| 失败登录 | `/var/log/btmp` | 失败登录（二进制格式，使用 `lastb` 读取） |
| Bash 历史 | `~/.bash_history` | 每用户命令历史 |
| SSH 密钥 | `~/.ssh/authorized_keys` | 已授权公钥 |
| Crontab | `/etc/crontab`, `/var/spool/cron/crontabs/` | 计划任务 |
| Systemd 服务 | `/etc/systemd/system/` | 服务定义 |
| LD_PRELOAD | `/etc/ld.so.preload` | 共享库预加载 |
| SUID 二进制 | `find / -perm -4000` | Setuid 可执行文件 |

## last / lastb——登录历史

### 语法
```bash
last -f /var/log/wtmp              # 成功登录
lastb -f /var/log/btmp             # 失败登录
last -i -f /var/log/wtmp           # 显示 IP 地址
last -s 2024-01-15 -t 2024-01-20  # 时间范围过滤
```

### 输出格式
```
user     pts/0   192.168.1.50  Mon Jan 15 09:00  still logged in
```

## chkrootkit——Rootkit 扫描器

### 语法
```bash
chkrootkit                    # 完整扫描
chkrootkit -r /mnt/evidence   # 扫描挂载的证据
chkrootkit -q                 # 静默模式（仅显示感染项）
```

## rkhunter——Rootkit Hunter

### 语法
```bash
rkhunter --check                    # 完整系统检查
rkhunter --check --rootdir /mnt/ev  # 检查证据根目录
rkhunter --list tests               # 列出可用测试
rkhunter --propupd                  # 更新文件属性数据库
```

### 检查类别
| 检查项 | 描述 |
|-------|-------------|
| `rootkits` | 已知 rootkit 特征 |
| `trojans` | 被木马化的系统二进制文件 |
| `properties` | 文件权限异常 |
| `filesystem` | 隐藏文件和目录 |

## auditd 日志解析

### ausearch 语法
```bash
ausearch -m execve -ts recent         # 最近的命令执行
ausearch -m USER_AUTH -ts today        # 今日认证事件
ausearch -k suspicious_activity       # 自定义审计规则 key
ausearch -ua 0 -ts today              # root 用户操作
```

### aureport 语法
```bash
aureport --auth                       # 认证摘要
aureport --login                      # 登录摘要
aureport --file                       # 文件访问摘要
aureport --summary                    # 总体摘要
```

## osquery——基于 SQL 的系统查询

### 语法
```bash
osqueryi "SELECT * FROM users WHERE uid = 0"
osqueryi "SELECT * FROM crontab"
osqueryi "SELECT * FROM authorized_keys"
osqueryi "SELECT * FROM suid_bin"
osqueryi "SELECT * FROM process_open_sockets"
```

### 关键数据表
| 数据表 | 内容 |
|-------|---------|
| `users` | 用户账户信息 |
| `crontab` | Cron 作业条目 |
| `authorized_keys` | SSH 授权密钥 |
| `suid_bin` | SUID 二进制文件 |
| `process_open_sockets` | 按进程的网络连接 |
| `shell_history` | 命令历史条目 |

## Plaso / log2timeline——超时间线

### 语法
```bash
log2timeline.py /cases/timeline.plaso /mnt/evidence
psort.py -o l2tcsv /cases/timeline.plaso > timeline.csv
psort.py -o l2tcsv /cases/timeline.plaso "date > '2024-01-15'"
```

## AIDE——文件完整性

### 语法
```bash
aide --init                    # 初始化数据库
aide --check                   # 检查变更
aide --compare                 # 比较数据库
```

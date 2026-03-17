# API 参考：Linux CIS Benchmark 加固

## CIS Benchmark 章节

| 章节 | 主题 |
|------|------|
| 1 | 初始设置（文件系统、更新、安全引导） |
| 2 | 服务（inetd、特殊用途服务） |
| 3 | 网络配置（参数、防火墙） |
| 4 | 日志记录和审计（auditd、rsyslog） |
| 5 | 访问、认证和授权（SSH、PAM） |
| 6 | 系统维护（文件权限） |

## 关键 sysctl 参数

### 网络加固
```bash
sysctl -w net.ipv4.ip_forward=0
sysctl -w net.ipv4.conf.all.send_redirects=0
sysctl -w net.ipv4.conf.all.accept_source_route=0
sysctl -w net.ipv4.conf.all.accept_redirects=0
sysctl -w net.ipv4.conf.all.log_martians=1
sysctl -w net.ipv4.tcp_syncookies=1
```

### 持久化配置
```bash
# /etc/sysctl.d/99-hardening.conf
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
```

## SSH 加固（/etc/ssh/sshd_config）

| 参数 | 推荐值 |
|------|--------|
| PermitRootLogin | no |
| PasswordAuthentication | no |
| Protocol | 2 |
| MaxAuthTries | 4 |
| ClientAliveInterval | 300 |
| ClientAliveCountMax | 3 |
| X11Forwarding | no |
| AllowTcpForwarding | no |

## 服务管理

### 禁用不必要的服务
```bash
systemctl disable avahi-daemon
systemctl disable cups
systemctl disable rpcbind
systemctl mask service_name
```

### 检查已启用的服务
```bash
systemctl list-unit-files --type=service --state=enabled
```

## 审计规则（/etc/audit/rules.d/）

### 监控关键文件
```bash
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
```

### 监控系统调用
```bash
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b64 -S mount -k mounts
```

## 文件权限

| 文件 | 所有者 | 权限 |
|------|--------|------|
| `/etc/passwd` | root:root | 644 |
| `/etc/shadow` | root:shadow | 000 或 640 |
| `/etc/group` | root:root | 644 |
| `/etc/gshadow` | root:shadow | 000 或 640 |

## 自动化工具

### OpenSCAP
```bash
oscap xccdf eval --profile cis \
    --results results.xml \
    /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
```

### Lynis
```bash
lynis audit system --cronjob --quiet
```

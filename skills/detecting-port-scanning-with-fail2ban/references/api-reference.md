# Fail2ban 端口扫描检测 API 参考

## fail2ban-client CLI

```bash
# 服务状态
fail2ban-client status

# Jail 状态
fail2ban-client status sshd

# 手动封禁 IP
fail2ban-client set sshd banip 192.168.1.100

# 解封 IP
fail2ban-client set sshd unbanip 192.168.1.100

# 重新加载配置
fail2ban-client reload

# 获取 jail 封禁时长
fail2ban-client get sshd bantime

# 设置封禁时长
fail2ban-client set sshd bantime 7200
```

## Jail 配置（/etc/fail2ban/jail.local）

```ini
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 5
banaction = iptables-multiport

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 3600

[portscan]
enabled = true
filter = portscan
logpath = /var/log/syslog
maxretry = 3
findtime = 300
bantime = 86400
action = iptables-allports[name=portscan]
```

## 自定义过滤器（/etc/fail2ban/filter.d/portscan.conf）

```ini
[Definition]
failregex = UFW BLOCK .* SRC=<HOST>
            iptables .* SRC=<HOST> .* DPT=
ignoreregex =
```

## 封禁动作

| 动作 | 描述 |
|--------|-------------|
| `iptables-multiport` | 通过 iptables 封禁特定端口 |
| `iptables-allports` | 通过 iptables 封禁所有端口 |
| `nftables-multiport` | 通过 nftables 封禁 |
| `firewallcmd-rich-rules` | 通过 firewalld 封禁 |
| `sendmail-whois` | 带 WHOIS 的邮件通知 |
| `abuseipdb` | 向 AbuseIPDB 举报 |

## 日志解析模式

```bash
# Fail2ban 日志——按 IP 统计封禁数
grep "Ban " /var/log/fail2ban.log | grep -oP '\d+\.\d+\.\d+\.\d+' | sort | uniq -c | sort -rn

# Auth.log——SSH 登录失败
grep "Failed password" /var/log/auth.log | grep -oP 'from \K\d+\.\d+\.\d+\.\d+' | sort | uniq -c | sort -rn

# Syslog——被阻止的连接（UFW）
grep "UFW BLOCK" /var/log/syslog | grep -oP 'SRC=\K\d+\.\d+\.\d+\.\d+' | sort | uniq -c | sort -rn
```

## 递进封禁时长（recidive jail）

```ini
[recidive]
enabled = true
filter = recidive
logpath = /var/log/fail2ban.log
bantime = 604800   # 对重复违规者封禁 1 周
findtime = 86400
maxretry = 3
```

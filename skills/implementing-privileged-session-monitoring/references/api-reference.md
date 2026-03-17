# API 参考：特权会话监控

## SSH 认证日志解析
```bash
# 日志路径
/var/log/auth.log       # Debian/Ubuntu
/var/log/secure          # RHEL/CentOS

# 提取 SSH 会话
grep "sshd.*Accepted" /var/log/auth.log
grep "sshd.*Failed" /var/log/auth.log

# 按源 IP 统计
grep "sshd.*Accepted" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn
```

## Windows RDP 事件 ID
| 事件 ID | 日志 | 描述 |
|----------|-----|------------|
| 4624 (Type 10) | Security | RDP 登录成功 |
| 4625 (Type 10) | Security | RDP 登录失败 |
| 1149 | TerminalServices-RemoteConnectionManager | RDP 连接已建立 |
| 21 | TerminalServices-LocalSessionManager | 会话登录成功 |
| 24 | TerminalServices-LocalSessionManager | 会话已断开 |
| 25 | TerminalServices-LocalSessionManager | 会话已重新连接 |

## PowerShell RDP 查询
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} |
  Where-Object {$_.Properties[8].Value -eq 10} |
  Select-Object TimeCreated,
    @{N='User';E={$_.Properties[5].Value}},
    @{N='SourceIP';E={$_.Properties[18].Value}}
```

## CyberArk PSM REST API
```bash
# 获取活跃会话
curl -H "Authorization: $CYBERARK_TOKEN" \
  "https://pvwa.example.com/PasswordVault/api/LiveSessions"

# 获取会话录制
curl -H "Authorization: $CYBERARK_TOKEN" \
  "https://pvwa.example.com/PasswordVault/api/Recordings?Limit=100"
```

## 会话策略字段
| 策略 | 默认值 | 描述 |
|--------|---------|------------|
| max_duration_hours | 8 | 最大会话时长 |
| max_idle_minutes | 30 | 空闲时自动断开 |
| require_mfa | true | 访问需要 MFA |
| record_session | true | 完整会话录制 |
| allowed_hours | 06:00-22:00 | 允许访问的时间窗口 |

## 受限命令（告警触发器）
| 模式 | 风险 |
|---------|------|
| `rm -rf /` | 破坏性删除 |
| `dd if=` | 磁盘覆写 |
| `chmod 777` | 权限过大 |
| `iptables -F` | 清除防火墙规则 |
| `passwd root` | 修改 root 密码 |

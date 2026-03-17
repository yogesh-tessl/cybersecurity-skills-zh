# 用于检测的 Windows 事件日志 — API 参考

## 关键 PowerShell Cmdlet

| Cmdlet | 描述 |
|--------|------|
| `auditpol /get /category:*` | 查看高级审计策略 |
| `auditpol /set /subcategory:"Process Creation" /success:enable` | 启用审计子类别 |
| `Get-WinEvent -ListLog *` | 列出可用事件日志 |
| `wevtutil sl Security /ms:1073741824` | 将安全日志最大大小设置为 1 GB |

## 用于检测的关键事件 ID

| 事件 ID | 日志 | 描述 |
|---------|------|------|
| 4624/4625 | Security | 登录成功/失败 |
| 4662 | Security | 目录服务对象访问 |
| 4688 | Security | 进程创建（含命令行） |
| 4698 | Security | 创建计划任务 |
| 4720 | Security | 创建用户账户 |
| 4732 | Security | 成员添加到安全组 |
| 4768/4769 | Security | Kerberos TGT/服务票据 |
| 1 | Sysmon | 进程创建（含哈希值） |
| 3 | Sysmon | 网络连接 |
| 7 | Sysmon | 镜像加载（DLL） |
| 11 | Sysmon | 文件创建 |
| 4104 | PowerShell | 脚本块日志 |

## 推荐日志大小

| 日志 | 最小大小 |
|------|----------|
| Security | 1 GB |
| Sysmon/Operational | 512 MB |
| PowerShell/Operational | 256 MB |
| System | 256 MB |

## 外部参考资料

- [Microsoft 审计策略](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing)
- [Sysmon 配置](https://github.com/SwiftOnSecurity/sysmon-config)
- [MITRE ATT&CK 数据源](https://attack.mitre.org/datasources/)

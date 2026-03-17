# 检测权限提升尝试——API 参考

## Windows 权限提升技术

| 技术 | MITRE ID | 检测方式 |
|------|----------|---------|
| UAC 绕过 | T1548.002 | eventvwr.exe、fodhelper.exe |
| 令牌操控 | T1134 | SeDebugPrivilege（事件 4672） |
| 服务修改 | T1543.003 | sc config binpath= |
| Potato 漏洞利用 | T1134.001 | JuicyPotato、PrintSpoofer |
| 计划任务 | T1053.005 | schtasks /ru SYSTEM |

## Linux 权限提升技术

| 技术 | MITRE ID | 检测方式 |
|------|----------|---------|
| SUID 滥用 | T1548.001 | find -perm 4000 |
| Sudo 利用 | T1548.003 | sudo -l 枚举 |
| 内核漏洞利用 | T1068 | DirtyPipe、PwnKit |
| Cron 滥用 | T1053.003 | crontab 修改 |

## 关键 Windows 事件 ID

| 事件 ID | 检测内容 |
|---------|---------|
| 4672 | 分配特殊权限 |
| 4688 | 进程创建 |
| Sysmon 1 | 带命令行的进程创建 |

## Splunk SPL

```spl
index=wineventlog (EventCode=4672 OR EventCode=4688)
| where match(PrivilegeList, "SeDebugPrivilege")
   OR match(CommandLine, "(?i)(fodhelper|juicypotato)")
| table _time User CommandLine Computer
```

## CLI 使用方法

```bash
python agent.py --evtx-file Sysmon.evtx
python agent.py --text-log auth.log
```

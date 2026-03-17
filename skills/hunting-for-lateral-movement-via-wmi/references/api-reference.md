# API 参考：狩猎通过 WMI 进行的横向移动

## 检测事件 ID

| 来源 | 事件 ID | 描述 |
|------|--------|------|
| 安全 | 4688 | 进程创建（启用命令行审计） |
| Sysmon | 1 | 进程创建（含完整详情） |
| WMI-Activity | 5857 | WMI 提供者已加载 |
| WMI-Activity | 5860 | WMI 临时事件消费者 |
| WMI-Activity | 5861 | WMI 永久事件消费者 |

## WMI 横向移动进程链

```
源主机：                          目标主机：
wmic.exe                  -->  WmiPrvSE.exe
  process call create            -> cmd.exe /q /c <command>
                                    -> 1> \\127.0.0.1\admin$\__<timestamp> 2>&1
```

## 关键检测模式

| 模式 | 指标 | MITRE |
|------|------|-------|
| WmiPrvSE -> cmd.exe | 远程命令执行 | T1047 |
| WmiPrvSE -> powershell.exe | 通过 WMI 的远程 PowerShell | T1047 |
| cmd.exe /q /c ... admin$ | WMI 输出重定向 | T1047 |
| 事件 5861 消费者 | WMI 事件订阅持久化 | T1546.003 |
| wmic process call create | 直接 WMI 进程创建 | T1047 |

## WmiPrvSE.exe 的可疑子进程

| 进程 | 风险等级 | 上下文 |
|------|---------|--------|
| cmd.exe | 高 | 命令执行 |
| powershell.exe | 高 | 脚本执行 |
| mshta.exe | 严重 | HTA 脚本执行 |
| cscript.exe | 高 | VBScript/JScript |
| regsvr32.exe | 高 | COM 对象注册 |
| rundll32.exe | 高 | DLL 执行 |

## 命令行正则模式

```python
# 通过 cmd 的 WMI 远程执行
r"cmd\.exe\s+/[qQ]\s+/[cC]"

# 输出到 admin$ 共享
r"\\\\127\.0\.0\.1\\admin\$\\__\d+"

# WMIC 进程创建
r"wmic\s+.*process\s+call\s+create"
```

## Sysmon 事件 1 关键字段

| 字段 | 描述 |
|------|------|
| Image | 创建进程的完整路径 |
| ParentImage | 父进程的完整路径 |
| CommandLine | 进程命令行参数 |
| User | 创建进程的账户 |
| ProcessGuid | 进程唯一标识符 |
| ParentProcessGuid | 父进程标识符 |

## WMI-Activity 日志位置

```
%SystemRoot%\System32\winevt\Logs\Microsoft-Windows-WMI-Activity%4Operational.evtx
```

## 参考资料

- MITRE T1047（WMI）: https://attack.mitre.org/techniques/T1047/
- MITRE T1546.003（WMI 事件订阅）: https://attack.mitre.org/techniques/T1546/003/
- 检测 WMI 横向移动: https://imphash.medium.com/detecting-lateral-movement-101-part-2
- JPCERT 横向移动: https://www.jpcert.or.jp/english/pub/sr/20170612ac-ir_research_en.pdf

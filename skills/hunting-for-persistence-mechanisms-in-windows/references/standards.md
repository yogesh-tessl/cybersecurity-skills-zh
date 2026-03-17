# 标准与参考资料 - Windows 持久化机制狩猎

## MITRE ATT&CK 持久化技术（Persistence，TA0003）

### 启动或登录自启动执行（T1547）
| 子技术 | 名称 | 注册表/位置 |
|---------------|------|-------------------|
| T1547.001 | Registry Run Keys / Startup Folder | HKLM/HKCU Run, RunOnce, Startup |
| T1547.002 | Authentication Package | HKLM\SYSTEM\CurrentControlSet\Control\Lsa |
| T1547.003 | Time Providers | HKLM\System\CurrentControlSet\Services\W32Time\TimeProviders |
| T1547.004 | Winlogon Helper DLL | HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon |
| T1547.005 | Security Support Provider | HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages |
| T1547.006 | Kernel Modules and Extensions | 驱动加载 |
| T1547.009 | Shortcut Modification | Startup 目录中的 .lnk 文件 |
| T1547.010 | Port Monitors | HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors |
| T1547.012 | Print Processors | HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments |
| T1547.014 | Active Setup | HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components |
| T1547.015 | Login Items | （macOS） |

### 创建或修改系统进程（T1543）
| 子技术 | 名称 |
|---------------|------|
| T1543.003 | Windows Service |
| T1543.004 | Launch Daemon（macOS/Linux） |

### 计划任务/作业（T1053）
| 子技术 | 名称 |
|---------------|------|
| T1053.005 | Scheduled Task |
| T1053.003 | Cron |
| T1053.002 | At |

### 事件触发执行（T1546）
| 子技术 | 名称 |
|---------------|------|
| T1546.001 | Change Default File Association |
| T1546.002 | Screensaver |
| T1546.003 | WMI Event Subscription |
| T1546.004 | Unix Shell Configuration Modification |
| T1546.007 | Netsh Helper DLL |
| T1546.008 | Accessibility Features（sethc, utilman, narrator） |
| T1546.010 | AppInit DLLs |
| T1546.011 | Application Shimming |
| T1546.012 | Image File Execution Options Injection |
| T1546.013 | PowerShell Profile |
| T1546.015 | COM Hijacking |
| T1546.016 | Installer Packages |

### 劫持执行流（T1574）
| 子技术 | 名称 |
|---------------|------|
| T1574.001 | DLL Search Order Hijacking |
| T1574.002 | DLL Side-Loading |
| T1574.006 | Dynamic Linker Hijacking |
| T1574.008 | Path Interception by Search Order Hijacking |
| T1574.009 | Path Interception by Unquoted Service Path |
| T1574.011 | Services Registry Permissions Weakness |
| T1574.012 | COR_PROFILER |

## 关键注册表持久化位置

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit
HKLM\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom
HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components
```

## 检测事件 ID

| 来源 | 事件 ID | 含义 |
|--------|----------|---------|
| Sysmon | 12 | 注册表对象创建/删除 |
| Sysmon | 13 | 注册表值设置 |
| Sysmon | 14 | 注册表对象重命名 |
| Sysmon | 19 | WMI EventFilter 创建 |
| Sysmon | 20 | WMI EventConsumer 创建 |
| Sysmon | 21 | WMI ConsumerToFilter 绑定 |
| Windows Security | 4697 | 已安装服务 |
| Windows Security | 4698 | 已创建计划任务 |
| Windows Security | 4699 | 已删除计划任务 |
| Windows Security | 7045 | 已安装新服务 |
| Task Scheduler | 106 | 已注册任务 |
| Task Scheduler | 140 | 已更新任务 |

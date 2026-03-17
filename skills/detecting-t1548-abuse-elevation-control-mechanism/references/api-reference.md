# T1548 提升控制机制滥用检测——API 参考

## MITRE ATT&CK T1548 子技术

| 子技术 | 名称 | 平台 |
|--------|------|------|
| T1548.001 | Setuid 和 Setgid | Linux/macOS |
| T1548.002 | 绕过用户账户控制 | Windows |
| T1548.003 | Sudo 和 Sudo 缓存 | Linux/macOS |
| T1548.004 | 带提示的提升执行 | macOS |

## UAC 绕过——自动提升二进制文件

### 已知自动提升目标
| 二进制文件 | 绕过方法 |
|-----------|---------|
| `fodhelper.exe` | 注册表键劫持 |
| `computerdefaults.exe` | ms-settings 处理程序 |
| `eventvwr.exe` | mscfile 处理程序 |
| `sdclt.exe` | 应用路径劫持 |
| `wsreset.exe` | 绕过 Defender |
| `cmstp.exe` | INF 文件执行 |

### UAC 绕过的注册表键
```
HKCU\Software\Classes\ms-settings\Shell\Open\command
HKCU\Software\Classes\mscfile\Shell\Open\command
```

## Windows UAC 配置

### 检查 UAC 级别
```powershell
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
# EnableLUA = 1（UAC 已启用）
# ConsentPromptBehaviorAdmin = 0-5
```

### ConsentPromptBehaviorAdmin 值
| 值 | 行为 |
|----|------|
| 0 | 无需提示直接提升 |
| 1 | 在安全桌面上提示输入凭据 |
| 2 | 在安全桌面上提示同意 |
| 5 | 提示同意（默认） |

## Linux 权限提升

### sudo 配置检查
```bash
sudo -l                    # 列出允许的命令
cat /etc/sudoers           # 完整 sudoers 文件
visudo -c                  # 验证语法
```

### 查找 SUID 二进制文件
```bash
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null   # SGID
```

### GTFOBins sudo 逃逸
| 二进制文件 | 逃逸方式 |
|-----------|---------|
| `vim` | `sudo vim -c ':!/bin/bash'` |
| `find` | `sudo find . -exec /bin/bash \;` |
| `python` | `sudo python -c 'import os; os.system("/bin/bash")'` |
| `nmap` | `sudo nmap --interactive`（旧版本） |

## Sysmon 检测规则

### 事件 13——注册表值设置
```xml
<RegistryEvent onmatch="include">
  <TargetObject condition="contains">ms-settings\Shell\Open\command</TargetObject>
  <TargetObject condition="contains">mscfile\Shell\Open\command</TargetObject>
</RegistryEvent>
```

## Sigma 规则——UAC 绕过
```yaml
title: UAC Bypass via Fodhelper
logsource:
    product: windows
    category: registry_set
detection:
    selection:
        TargetObject|contains: 'ms-settings\Shell\Open\command'
    condition: selection
level: critical
```

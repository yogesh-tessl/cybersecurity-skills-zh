# 标准与参考资料 - T1548 提升控制机制滥用

## MITRE ATT&CK 子技术

| 子技术编号 | 平台 | 描述 |
|--------------|----------|-------------|
| T1548.001 | Linux/macOS | Setuid 和 Setgid 二进制滥用 |
| T1548.002 | Windows | 绕过用户账户控制（UAC Bypass） |
| T1548.003 | Linux/macOS | Sudo 及 Sudo 缓存 |
| T1548.004 | macOS | 带提示的提升执行 |

## 已知 UAC 绕过方法（60 种以上）

| 方法 | 二进制文件 | 注册表键 | 检测方式 |
|--------|--------|-------------|-----------|
| fodhelper | fodhelper.exe | ms-settings\shell\open\command | 注册表 + 进程创建 |
| eventvwr | eventvwr.exe | mscfile\shell\open\command | 注册表 + 进程创建 |
| sdclt | sdclt.exe | exefile\shell\open\command | 注册表 + 进程创建 |
| computerdefaults | computerdefaults.exe | ms-settings\shell\open\command | 注册表 + 进程创建 |
| CMSTP | cmstp.exe | N/A（INF 文件） | 带 /s /ni 参数的进程创建 |
| slui | slui.exe | exefile\shell\open\command | 注册表 + 进程创建 |
| DiskCleanup | cleanmgr.exe | 环境变量劫持 | 环境变量 + 进程 |

## 需监控的 UAC 相关注册表键

| 注册表键 | 用途 |
|-------------|---------|
| HKCU\Software\Classes\ms-settings\shell\open\command | fodhelper/computerdefaults 绕过 |
| HKCU\Software\Classes\mscfile\shell\open\command | eventvwr 绕过 |
| HKCU\Software\Classes\exefile\shell\open\command | sdclt/slui 绕过 |
| HKCU\Software\Classes\Folder\shell\open\command | 文件夹处理程序绕过 |
| HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA | UAC 禁用 |
| HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin | UAC 级别 |

## 检测事件

| 来源 | 事件 ID | 描述 |
|--------|----------|-------------|
| Sysmon | 1 | 自动提升进程创建 |
| Sysmon | 12 | 注册表键创建（UAC 相关键） |
| Sysmon | 13 | 注册表值修改 |
| Security | 4688 | 带提升的进程创建 |
| Security | 4657 | 注册表值修改审计 |

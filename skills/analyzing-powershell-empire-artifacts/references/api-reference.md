# PowerShell Empire 工件检测参考

## 启用脚本块日志（GPO）

```
Computer Configuration > Administrative Templates > Windows Components >
Windows PowerShell > Turn on PowerShell Script Block Logging: Enabled
```

注册表：`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
- `EnableScriptBlockLogging` = 1

## 启用模块日志（GPO）

```
Computer Configuration > Administrative Templates > Windows Components >
Windows PowerShell > Turn on Module Logging: Enabled
Module Names: *
```

## 关键事件 ID

| 事件 ID | 日志 | 描述 |
|---------|------|------|
| 4104 | Microsoft-Windows-PowerShell/Operational | 脚本块日志——捕获执行的脚本文本 |
| 4103 | Microsoft-Windows-PowerShell/Operational | 模块日志——捕获管道执行详情 |
| 4688 | Security | 进程创建——捕获命令行参数 |
| 800 | Windows PowerShell | 管道执行（旧版） |

## 默认 Empire 启动器模式

```
powershell -noP -sta -w 1 -enc <Base64-payload>
```

### 启动器标志

| 标志 | 含义 |
|------|------|
| `-noP` | 无配置文件——跳过 PowerShell 配置文件脚本 |
| `-sta` | 单线程公寓模式 |
| `-w 1` | 窗口样式隐藏 |
| `-enc` | 编码命令（Base64 UTF-16LE） |

## Empire Stager IOC 模式

| 模式 | 上下文 |
|------|--------|
| `System.Net.WebClient` | 从监听器下载 stager payload |
| `.DownloadString()` | 从 C2 获取 PowerShell 脚本 |
| `.DownloadData()` | 从 C2 获取二进制数据 |
| `[System.Convert]::FromBase64String` | 解码嵌入的 payload |
| `IEX()` / `Invoke-Expression` | 执行下载的脚本 |
| `New-Object System.Net.WebClient` | 创建用于下载的 Web 客户端 |

## Empire 模块签名

| 模块 | MITRE | 描述 |
|------|-------|------|
| `Invoke-Mimikatz` | T1003.001 | 通过 Mimikatz 进行凭据转储 |
| `Invoke-Kerberoast` | T1558.003 | 请求服务票据用于离线破解 |
| `Invoke-TokenManipulation` | T1134 | 访问令牌操控 |
| `Invoke-PSInject` | T1055.012 | 进程镂空注入 |
| `Invoke-DCOM` | T1021.003 | 通过 DCOM 进行横向移动 |
| `Invoke-SMBExec` | T1021.002 | 基于 SMB 的横向移动 |
| `Invoke-WMIExec` | T1047 | 基于 WMI 的执行 |
| `Invoke-RunAs` | T1134.002 | 使用备用令牌创建进程 |
| `Invoke-SessionGopher` | T1552.001 | 提取保存的会话凭据 |
| `Install-SSP` | T1547.005 | 安全支持提供者持久化 |
| `New-GPOImmediateTask` | T1484.001 | 滥用 GPO 执行 |

## 默认 Empire 暂存 URI

```
/login/process.php
/admin/get.php
/admin/news.php
/news.php
/login/process.jsp
```

## Splunk 检测查询

```spl
index=wineventlog source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104
| where match(ScriptBlockText, "(?i)system\.net\.webclient") AND match(ScriptBlockText, "(?i)frombase64string")
| stats count by Computer, UserID, ScriptBlockText
```

## Elastic KQL 检测

```
event.code: "4104" AND powershell.file.script_block_text: (*System.Net.WebClient* AND *FromBase64String*)
```

## MITRE ATT&CK 映射

- **T1059.001** — 命令和脚本解释器：PowerShell
- **T1071.001** — 应用层协议：Web 协议
- **T1027** — 混淆文件或信息
- **T1105** — 入侵工具传输

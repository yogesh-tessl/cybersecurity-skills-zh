# API 参考：内存取证 Agent（Volatility 3）

## 概述

使用 Volatility 3 自动化内存取证分析：进程列表、网络连接、进程注入检测、命令行提取以及隐藏驱动程序/Rootkit 检测。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| volatility3 | >=2.0 | 内存取证框架（subprocess） |

## CLI 用法

```bash
python agent.py --memory-file memory.raw --output forensics_report.json
```

## 关键函数

### `run_volatility(memory_file, plugin, extra_args)`
通过 subprocess 执行 Volatility 3 插件，并将制表符分隔的输出解析为字典列表。

### `analyze_processes(memory_file)`
运行 `windows.pslist` 并标记与已知进攻性工具匹配的进程（mimikatz、cobalt、meterpreter、psexec）。

### `analyze_network_connections(memory_file)`
运行 `windows.netscan` 提取网络连接并过滤 ESTABLISHED 状态的连接。

### `detect_process_injection(memory_file)`
运行 `windows.malfind` 检测进程内存中的注入代码（含可执行内容的 RWX 页面）。

### `analyze_dlls(memory_file, pid)`
通过 `windows.dlllist` 列出特定进程或所有进程加载的 DLL。

### `extract_command_history(memory_file)`
运行 `windows.cmdline` 并标记可疑模式（编码的 PowerShell、凭据转储、LOLBin）。

### `check_kernel_modules(memory_file)`
比较 `windows.modules` 与 `windows.driverscan` 以检测隐藏/Rootkit 驱动程序。

## 使用的 Volatility 3 插件

| 插件 | 用途 |
|------|------|
| `windows.pslist` | 列出运行中的进程 |
| `windows.netscan` | 提取网络连接 |
| `windows.malfind` | 检测进程注入 |
| `windows.dlllist` | 列出已加载的 DLL |
| `windows.cmdline` | 提取命令行参数 |
| `windows.registry.hivelist` | 列出注册表配置单元 |
| `windows.modules` | 列出内核模块 |
| `windows.driverscan` | 扫描驱动程序对象 |

## 可疑进程指标

标记的进程：mimikatz、procdump、psexec、cobalt、beacon、meterpreter、nc.exe、ncat、certutil、bitsadmin、mshta、regsvr32、wscript、cscript。

## 可疑命令模式

标记的命令：`powershell -enc`、`invoke-expression`、`downloadstring`、`net user`、`sekurlsa`、`lsadump`、`reg save`、`vssadmin`、`certutil -urlcache`、`bitsadmin /transfer`。

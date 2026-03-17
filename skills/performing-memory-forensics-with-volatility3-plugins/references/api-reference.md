# API 参考 — 使用 Volatility3 插件进行内存取证

## 使用的库
- **subprocess**：以 JSON 输出执行 Volatility3 CLI
- **json**：解析 Volatility3 JSON 结果

## CLI 接口
```
python agent.py plugin --dump memory.raw --name pslist [--args --pid 1234]
python agent.py malproc --dump memory.raw
python agent.py inject --dump memory.raw
python agent.py network --dump memory.raw
python agent.py triage --dump memory.raw
```

## 核心函数

### `run_vol3_plugin(memory_dump, plugin_name, extra_args)` — 执行任意 Vol3 插件
支持 18 个内置插件，含 JSON 输出解析。

### `detect_malicious_processes(memory_dump)` — 可疑进程检测
将 pslist 与 15 个已知攻击工具（mimikatz、cobalt、rubeus 等）进行比对。
标记 cmd.exe 和 PowerShell 执行行为。

### `detect_injected_code(memory_dump)` — 通过 malfind 检测代码注入
识别具有可执行、非镜像支持页面的内存区域。

### `analyze_network_connections(memory_dump)` — 网络痕迹提取
通过 netscan 提取连接信息，过滤外部（非 RFC1918）连接。

### `full_triage(memory_dump)` — 综合分析
在单次报告中运行进程 + 注入 + 网络分析。

## 支持的 Volatility3 插件
| 插件 | 类 | 用途 |
|------|-----|------|
| pslist | windows.pslist.PsList | 进程列表 |
| psscan | windows.psscan.PsScan | 隐藏进程扫描 |
| malfind | windows.malfind.Malfind | 代码注入检测 |
| netscan | windows.netscan.NetScan | 网络连接 |
| cmdline | windows.cmdline.CmdLine | 进程命令行 |
| dlllist | windows.dlllist.DllList | 已加载 DLL |
| hashdump | windows.hashdump.Hashdump | 密码哈希提取 |
| svcscan | windows.svcscan.SvcScan | Windows 服务 |

## 依赖
```
pip install volatility3
```

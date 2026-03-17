# API 参考——狩猎异常服务安装

## 使用的库
- **python-evtx**：解析 Windows .evtx 事件日志文件
- **lxml**：解析 EVTX 记录的 XML 内容
- **re**：可疑二进制路径模式的正则匹配
- **collections.Counter**：统计数据聚合

## CLI 接口
```
python agent.py System.evtx parse
python agent.py System.evtx hunt
python agent.py System.evtx stats
python agent.py System.evtx full
```

## 核心函数

### `parse_evtx_events(evtx_path)` — 提取事件 ID 7045 记录
使用 `evtx.Evtx()` 打开 .evtx 文件，遍历记录，用 lxml 解析 XML。
提取字段：ServiceName、ImagePath、ServiceType、StartType、AccountName、timestamp。
命名空间：`http://schemas.microsoft.com/win/2004/08/events/event`

### `analyze_service_path(image_path)` — 二进制路径风险分析
匹配 17 个可疑模式（临时目录、PowerShell、编码命令、LOLBin、下载模式）。
对比 5 个合法路径前缀。
评分规则：非标准路径 +20，每个可疑指标 +15，最高 100 分。

### `hunt_suspicious_services(evtx_path)` — 主要狩猎引擎
结合解析和分析。LocalSystem 账户使用非标准二进制路径时额外 +20 风险分。结果按风险评分降序排列。

### `generate_statistics(results)` — 汇总统计
统计风险分布、热门指标、服务账户使用情况。

### `full_hunt(evtx_path)` — 综合威胁狩猎报告

## 可疑路径模式
| 模式 | 指标 |
|------|------|
| `\temp\`、`\tmp\` | temp_directory |
| `\appdata\` | appdata_directory |
| `\users\public\` | public_user_directory |
| `powershell.exe` | powershell_execution |
| `cmd.exe /c` | cmd_execution |
| `-enc`、`-encodedcommand` | encoded_command |
| `downloadstring`、`webclient` | download_pattern |
| `invoke-expression`、`iex` | invoke_expression |
| `mshta`、`regsvr32`、`rundll32` | lolbin_execution |

## 合法服务路径前缀
- `C:\Windows\System32\`
- `C:\Windows\SysWOW64\`
- `C:\Program Files\`
- `C:\Program Files (x86)\`
- `C:\Windows\Microsoft.NET\`

## 事件 ID 7045 字段
| 字段 | 描述 |
|------|------|
| ServiceName | 安装服务的显示名称 |
| ImagePath | 二进制路径和参数 |
| ServiceType | 用户模式服务、内核驱动程序等 |
| StartType | 自动启动、按需启动、启动时加载 |
| AccountName | 服务账户（LocalSystem 等） |

## MITRE ATT&CK 映射
- **T1543.003** — 创建或修改系统进程：Windows 服务
- 战术：持久化、权限提升

## 依赖项
- `python-evtx` >= 0.7.4
- `lxml` >= 4.9.0

# API 参考——狩猎启动文件夹持久化

## 使用的库
- **watchdog**：实时文件系统监控——`Observer`、`FileSystemEventHandler`
- **hashlib**：SHA-256 文件哈希计算
- **subprocess**：通过 `reg query` 查询注册表 Run 键
- **pathlib**：跨平台路径处理和文件元数据

## CLI 接口
```
python agent.py scan
python agent.py registry
python agent.py monitor --duration 120
python agent.py full
```

## 核心函数

### `get_startup_paths()` — 枚举启动目录
返回用户启动路径（`%APPDATA%\...\Startup`）和所有用户启动路径（`%PROGRAMDATA%\...\Startup`）。

### `analyze_file(filepath, scope)` — 单文件风险分析
计算 SHA-256 哈希，检查扩展名风险评分，评估文件年龄、大小和基线成员资格。按扩展名、时效和范围进行风险评分。

### `scan_startup_folders()` — 完整启动目录扫描
遍历两个启动路径中的所有文件，按风险评分排序返回。

### `check_registry_run_keys()` — 注册表自动启动审计
通过 `reg query` 查询 4 个注册表 Run 键：
- `HKCU\...\Run`、`HKCU\...\RunOnce`
- `HKLM\...\Run`、`HKLM\...\RunOnce`
标记包含 powershell、cmd.exe、临时路径、编码命令的条目。

### `StartupMonitorHandler` — Watchdog 事件处理器
继承 `FileSystemEventHandler`。处理 `on_created`、`on_modified`、`on_deleted`。对新文件运行 `analyze_file()` 并输出 JSON 告警。

### `monitor_startup(duration_seconds)` — 实时监控
创建 `Observer`，在所有启动路径上调度处理器，监控指定时长，返回检测到的事件。

### `full_hunt()` — 综合持久化狩猎

## 启动文件夹路径
| 范围 | 路径 |
|------|------|
| 当前用户 | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` |
| 所有用户 | `%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup` |

## 文件扩展名风险评分
| 扩展名 | 基础分 | 备注 |
|--------|--------|------|
| .ps1 | 45 | PowerShell 脚本 |
| .hta | 45 | HTML 应用程序 |
| .pif | 45 | 程序信息文件 |
| .vbs、.vbe | 40 | VBScript |
| .js、.jse | 40 | JScript |
| .wsf、.wsh | 35-40 | Windows 脚本 |
| .bat、.cmd | 35 | 批处理文件 |
| .exe | 30 | 可执行文件 |
| .scr | 40 | 屏幕保护程序（可执行） |
| .url | 20 | 互联网快捷方式 |
| .lnk | 15 | 快捷方式（通常合法） |

## 额外风险因素
| 因素 | 加分 |
|------|------|
| 7 天内创建 | +25 |
| 24 小时内创建 | +15 |
| 零字节文件 | +10 |
| 文件 > 10 MB | +10 |
| 不在基线中 | +10 |
| 所有用户范围 | +10 |

## MITRE ATT&CK 映射
- **T1547.001** — 启动或登录自动启动执行：注册表 Run 键/启动文件夹
- 战术：持久化、权限提升

## 依赖项
- `watchdog` >= 3.0.0
- Windows 操作系统（启动文件夹路径为 Windows 专有）

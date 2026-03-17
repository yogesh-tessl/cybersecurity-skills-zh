# API 参考——狩猎 Windows 持久化机制

## 使用的库
- **subprocess**：执行 `reg query`、`schtasks`、`wmic` 命令枚举持久化条目
- **csv**：解析 schtasks CSV 输出进行计划任务分析
- **re**：对可疑命令行指标进行正则匹配

## CLI 接口

```
python agent.py registry    # 枚举注册表 Run 键
python agent.py tasks       # 枚举计划任务
python agent.py services    # 枚举可疑服务
python agent.py all         # 执行所有持久化狩猎
```

## 核心函数

### `enumerate_registry_persistence()`
使用 `reg query` 查询 11 个常见注册表持久化位置，并标记匹配可疑指标的条目。

**返回值：** dict，包含 `total_entries`、`suspicious_entries` 和 `findings` 列表（每项含 `key`、`name`、`type`、`value`、`suspicious`）。

### `enumerate_scheduled_tasks()`
运行 `schtasks /query /fo CSV /v`，标记具有可疑操作或非 Microsoft 作者的任务。

**返回值：** dict，包含 `total_tasks`、`suspicious_tasks` 和 `findings` 列表。

### `enumerate_services()`
使用 `wmic service get` 列出服务，并标记从异常文件系统路径运行的服务。

**返回值：** dict，包含 `total_services`、`suspicious_services` 和过滤后的 `findings`。

### `parse_reg_output(output, parent_key)`
将 `reg query` 文本输出解析为包含 key、name、type、value 字段的结构化条目。

## 检查的注册表键
| 键路径 | 持久化类型 |
|--------|-----------|
| `HKLM\...\CurrentVersion\Run` | 自动启动程序 |
| `HKLM\...\Winlogon` | 登录脚本、Shell 替换 |
| `HKLM\...\Active Setup` | 每用户组件执行 |
| `HKLM\...\Services` | 服务二进制路径 |
| `HKLM\...\Image File Execution Options` | 调试器劫持 |

## 可疑指标
标记条目的模式：`\\temp\\`、`powershell.*-enc`、`mshta.exe`、`rundll32.exe`、`base64`、`downloadstring`、`\\users\\public\\`

## 依赖项
无需外部包——仅使用 Python 标准库和 Windows 内置命令。

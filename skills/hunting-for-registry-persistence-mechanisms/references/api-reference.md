# API 参考——狩猎注册表持久化机制

## 使用的库
- **subprocess**：执行 `reg query /s` 枚举注册表持久化键
- **re**：对注册表条目中的可疑值进行正则匹配
- **json**：基线文件读写和结构化输出

## CLI 接口

```
python agent.py scan [--categories run_keys winlogon ifeo] [--save-baseline out.json]
python agent.py compare --baseline baseline.json
```

## 核心函数

### `scan_persistence_keys(categories=None)`
跨 8 个类别枚举注册表持久化键，并标记可疑条目。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `categories` | list | 可选的扫描类别子集（默认：全部 8 个） |

**返回值：** dict，包含 `categories` 映射、`all_suspicious` 列表和 `total_suspicious` 计数。

### `compare_baseline(baseline_file, current_scan=None)`
将当前注册表状态与已保存的基线对比，检测新的持久化条目。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `baseline_file` | str | 之前扫描生成的基线 JSON 文件路径 |

**返回值：** dict，包含 `baseline_entries` 计数、`new_entries` 计数和 `findings` 列表。

## 扫描的注册表类别

| 类别 | 键 | MITRE 技术 |
|------|---|-----------|
| `run_keys` | Run、RunOnce、RunOnceEx | T1547.001 |
| `winlogon` | Winlogon Shell、Userinit | T1547.004 |
| `ifeo` | 映像文件执行选项 | T1546.012 |
| `appinit` | AppInit_DLLs | T1546.010 |
| `shell_extensions` | ShellExecuteHooks | T1546.015 |
| `browser_helpers` | 浏览器辅助对象 | T1176 |
| `com_hijack` | HKCU 中的 CLSID 覆盖 | T1546.015 |
| `boot_execute` | BootExecute、Session Manager | T1542.003 |

## 依赖项
无需外部包——使用 Python 标准库和 `reg.exe`。

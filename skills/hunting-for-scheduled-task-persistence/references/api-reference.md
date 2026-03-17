# API 参考——狩猎计划任务持久化

## 使用的库
- **subprocess**：执行 `schtasks /query` 和 `schtasks /query /xml` 进行任务枚举
- **csv**：解析 schtasks CSV 输出进行结构化任务分析
- **python-evtx**（Evtx）：解析安全 EVTX 中的事件 ID 4698（任务已创建）

## CLI 接口

```
python agent.py enumerate                    # 列出并对所有任务进行风险评分
python agent.py events --evtx-file <path>    # 扫描 EVTX 中的任务创建事件
python agent.py export --task-name <name>    # 导出任务 XML 定义
```

## 核心函数

### `enumerate_tasks()`
运行 `schtasks /query /fo CSV /v`，将每个任务分类为高/中/低风险。

**返回值：** dict，包含 `total_tasks`、`high_risk`、`medium_risk`、`suspicious_tasks`、`non_vendor_tasks`。

### `scan_event_log_4698(evtx_file)`
解析 Windows 安全 EVTX 中的事件 ID 4698（计划任务已创建）。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `evtx_file` | str | 安全 .evtx 日志文件路径 |

### `export_task_xml(task_name)`
使用 `schtasks /query /tn <name> /xml` 导出任务的完整 XML 定义。

## 风险分类
| 风险 | 标准 |
|------|------|
| **高** | 操作匹配可疑模式（powershell -enc、certutil、临时路径） |
| **中** | 非厂商任务（不在 \\Microsoft\\、\\Google\\ 等下） |
| **低** | 已知厂商任务前缀 |

## 依赖项
```
pip install python-evtx  # 可选，用于 EVTX 解析
```

# API 参考：使用 Plaso 执行时间线重建 Agent

## 概述

通过子进程封装 Plaso（log2timeline/psort），用于取证超级时间线生成、过滤、导出，以及自动化 CSV 分析（活动激增和来源分布）。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| csv | 标准库 | 时间线 CSV 解析 |
| subprocess | 标准库 | Plaso 工具执行 |

## 所需外部工具

| 工具 | 用途 |
|------|------|
| log2timeline.py | 从磁盘镜像生成取证时间线 |
| psort.py | 时间线过滤、排序和导出 |

## 核心函数

### `run_log2timeline(image_path, storage_file, parsers, filter_file)`
执行 log2timeline.py 将磁盘镜像解析到 Plaso 存储文件。
- **参数**：`image_path`（str）、`storage_file`（str）、`parsers`（str，可选）、`filter_file`（str，可选）
- **超时**：7200 秒（2 小时）
- **返回**：`dict`，包含 command、returncode、stdout、stderr

### `run_psort_export(storage_file, output_file, output_format, date_filter)`
从 Plaso 存储导出时间线为 CSV、JSONL 或动态格式。
- **格式**：`l2tcsv`、`json_line`、`dynamic`
- **返回**：`dict`，包含 command、returncode、output_file

### `create_filter_file(filter_path, paths)`
生成针对关键取证制品的 Plaso 过滤文件。
- **默认路径**：winevt、Prefetch、NTUSER.DAT、Chrome、Firefox、MFT、USN 日志、注册表

### `analyze_timeline_csv(csv_path, max_rows)`
对导出时间线进行统计分析：来源分布和每小时活动激增（>3 倍平均值）。
- **返回**：`dict`，包含 `total_events`、`source_counts`、`spike_hours`、`avg_events_per_hour`

### `generate_incident_window(storage_file, output_dir, start_date, end_date)`
导出特定日期范围内的事件用于聚焦分析。

### `full_pipeline(image_path, output_dir, parsers, start_date, end_date)`
端到端流水线：log2timeline -> psort 导出 -> CSV 分析 -> 事件窗口 -> JSONL 导出。

## 默认解析器

```
winevtx, prefetch, mft, usnjrnl, lnk, recycle_bin,
chrome_history, firefox_history, winreg
```

## 使用方法

```bash
python agent.py /cases/evidence.dd /cases/timeline/ "2024-01-15 00:00:00" "2024-01-20 23:59:59"
```

## 输出文件

| 文件 | 格式 | 用途 |
|------|------|------|
| evidence.plaso | SQLite | Plaso 中间存储 |
| full_timeline.csv | L2T CSV | 完整超级时间线 |
| incident_window.csv | L2T CSV | 过滤后的事件时段 |
| timeline.jsonl | JSON Lines | SIEM/Timesketch 导入 |

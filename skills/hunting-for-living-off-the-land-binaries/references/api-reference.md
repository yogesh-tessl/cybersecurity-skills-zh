# API 参考——狩猎系统内置工具滥用（LOLBin）

## 使用的库
- **elasticsearch**（elasticsearch-py）：查询 Elastic SIEM 获取 LOLBin 进程事件
- **python-evtx**（Evtx）：解析 Windows EVTX 事件日志获取 Sysmon 进程创建事件
- **re**：对可疑命令行参数模式进行正则匹配

## CLI 接口

```
python agent.py hunt --es-host <url> --index <pattern> [--api-key <key>] [--hours <n>]
python agent.py sysmon --evtx-file <path>
```

## 核心函数

### `hunt_lolbins_elastic(es_host, es_index, api_key=None, hours=24)`
查询 Elasticsearch 中 12 个 LOLBin 二进制文件的可疑参数模式。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `es_host` | str | Elasticsearch 主机 URL |
| `es_index` | str | 索引模式（默认：`logs-*`） |
| `api_key` | str | 可选 API 密钥 |
| `hours` | int | 回溯时间窗口（小时） |

**返回值：** dict，包含 `detections` 列表（每项含 `binary`、`mitre`、`count`、`events`）。

### `scan_sysmon_log(evtx_file)`
解析 Sysmon EVTX 日志中与 LOLBin 名称匹配的事件 ID 1（进程创建）。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `evtx_file` | str | Sysmon .evtx 文件路径 |

**返回值：** dict，包含 `lolbin_events` 数量和 `findings` 列表。

## 覆盖的 LOLBin

| 二进制文件 | MITRE 技术 | 可疑模式示例 |
|-----------|-----------|------------|
| certutil.exe | T1140、T1105 | `-urlcache`、`-decode`、`-encode` |
| mshta.exe | T1218.005 | `vbscript:`、`javascript:`、HTTP URL |
| regsvr32.exe | T1218.010 | `/s /n /u /i:`、`scrobj.dll` |
| rundll32.exe | T1218.011 | `javascript:`、`shell32.dll` |
| bitsadmin.exe | T1197 | `/transfer`、`/download` |
| wmic.exe | T1047 | `process call create`、`/node:` |
| powershell.exe | T1059.001 | `-enc`、`IEX`、`DownloadString`、`-w hidden` |

## 依赖项
```
pip install elasticsearch>=8.0 python-evtx
```

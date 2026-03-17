# API 参考——在终端日志中狩猎 LOLBin 执行

## 使用的库
- **csv**：解析从 SIEM 或 EDR 导出的终端日志 CSV 文件
- **python-evtx**（Evtx）：直接解析 Windows Sysmon EVTX 事件日志
- **re**：对可疑命令行模式进行正则匹配

## CLI 接口

```
python agent.py csv --file <csv_path> [--process-col Image] [--cmdline-col CommandLine]
python agent.py evtx --file <evtx_path>
```

## 核心函数

### `scan_csv_logs(csv_file, process_col, cmdline_col)`
扫描 CSV 导出的终端日志，查找带可疑参数的 LOLBin 进程执行。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `csv_file` | str | CSV 日志文件路径 |
| `process_col` | str | 进程映像路径的列名（默认：`Image`） |
| `cmdline_col` | str | 命令行的列名（默认：`CommandLine`） |

**返回值：** dict，包含 `total_findings`、`by_binary` 计数、`by_mitre` 计数、`findings` 列表。

### `scan_evtx_sysmon(evtx_file)`
解析 Sysmon EVTX 日志中与 LOLBin 签名匹配的事件 ID 1（进程创建）。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `evtx_file` | str | Sysmon .evtx 文件路径 |

**返回值：** dict，包含 `total_findings` 和带记录 ID、二进制名称、MITRE ID 的 `findings`。

## 检测的 LOLBin（14 个二进制文件）
certutil.exe、mshta.exe、regsvr32.exe、rundll32.exe、bitsadmin.exe、wmic.exe、
msiexec.exe、cmstp.exe、forfiles.exe、pcalua.exe、csc.exe、installutil.exe、
msbuild.exe、powershell.exe

## 输出格式
```json
{
  "total_findings": 12,
  "by_binary": {"powershell.exe": 5, "certutil.exe": 4},
  "by_mitre": {"T1059.001": 5, "T1140": 4},
  "findings": [{"binary": "...", "mitre": "...", "command_line": "..."}]
}
```

## 依赖项
```
pip install python-evtx
```

# API 参考：Windows 事件日志制品提取 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| evtx (python-evtx) | >=0.8 | 将 Windows EVTX 二进制日志文件解析为 JSON 记录 |

## CLI 用法

```bash
python scripts/agent.py \
  --evtx-dir /cases/case-001/evtx/ \
  --output-dir /cases/case-001/analysis/ \
  --output evtx_report.json

# 或指定单个文件：
python scripts/agent.py \
  --evtx-files Security.evtx System.evtx \
  --output-dir /cases/analysis/
```

## 函数说明

### `parse_evtx_file(evtx_path) -> list`
使用 PyEvtxParser 解析单个 EVTX 文件。返回包含 event_id、timestamp、channel、computer、event_data 的字典列表。

### `filter_critical_events(records) -> dict`
过滤 15 个关键事件 ID（4624、4625、4688、4697、1102 等）的记录，按事件 ID 分组。

### `detect_lateral_movement(records) -> list`
识别来自非本地 IP 的网络登录（Type 3）和 RDP（Type 10）。标记哈希传递指标（Type 9 + NTLM）。

### `detect_privilege_escalation(records) -> list`
检测特殊权限分配（4672）、组成员变更（4728/4732/4756）和账户创建（4720）。

### `detect_suspicious_processes(records) -> list`
将 4688 进程创建事件与已知攻击工具列表（mimikatz、psexec、rubeus 等）进行匹配。

### `detect_log_clearing(records) -> list`
识别审计日志清除事件（事件 ID 1102 和 104）。

### `detect_persistence(records) -> list`
检测服务安装（4697/7045）和计划任务创建（4698）。

### `analyze_evtx(evtx_paths, output_dir) -> dict`
协调多个 EVTX 文件的解析并运行所有检测函数。

## 关键事件 ID

| 事件 ID | 描述 |
|---------|------|
| 1102 | 审计日志已清除 |
| 4624 | 成功登录 |
| 4625 | 登录失败 |
| 4648 | 显式凭据登录 |
| 4672 | 分配了特殊权限 |
| 4688 | 新进程已创建 |
| 4697 | 服务已安装 |
| 4698 | 计划任务已创建 |
| 4720 | 用户账户已创建 |
| 7045 | 新服务已安装（系统日志） |

## 输出模式

```json
{
  "files_analyzed": ["/cases/evtx/Security.evtx"],
  "summary": {
    "total_records": 245678,
    "lateral_movement_alerts": 12,
    "suspicious_processes": 3,
    "persistence": 5
  },
  "findings": {
    "lateral_movement": [{"user": "admin", "source_ip": "10.0.0.5", "logon_type": "Network"}],
    "suspicious_processes": [{"matched_pattern": "mimikatz", "process": "m.exe"}]
  }
}
```

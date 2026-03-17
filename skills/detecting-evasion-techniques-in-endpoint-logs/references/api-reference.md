# API 参考：检测端点日志中的规避技术

## 用于规避检测的关键 Windows 事件 ID

| 事件 ID | 来源 | 规避技术 |
|---------|------|----------|
| 1102 | Security | 审计日志已清除（T1070.001） |
| Sysmon 2 | Sysmon | 时间戳伪造（T1070.006） |
| Sysmon 8 | Sysmon | CreateRemoteThread（T1055） |
| Sysmon 10 | Sysmon | 进程访问/LSASS（T1003） |
| 4688 | Security | 带命令行的进程创建 |

## python-evtx 用法

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Sysmon.evtx") as log:
    for record in log.records():
        xml = record.xml()
        # 解析 EventID、CommandLine、SourceImage、TargetImage
```

## 规避检测模式

```python
# 日志清除
r"wevtutil\s+(cl|clear-log)"
r"Clear-EventLog"
# 安全工具禁用
r"Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$true"
r"sc\s+(stop|delete)\s+WinDefend"
# AMSI 绕过
r"[Ref].Assembly.GetType.*AMSI"
r"amsiInitFailed"
```

## MITRE ATT&CK TA0005 技术

| 技术 | ID | 检测方法 |
|------|----|---------|
| 痕迹清除 | T1070 | 日志清除、文件删除 |
| 时间戳伪造 | T1070.006 | Sysmon 事件 ID 2 |
| 进程注入 | T1055 | Sysmon 事件 ID 8 |
| 破坏防御 | T1562.001 | AV/EDR 禁用命令 |
| AMSI 绕过 | T1562.001 | PowerShell AMSI 修补 |

## Splunk SPL 检测

```spl
index=sysmon (EventCode=2 OR EventCode=8 OR EventCode=10)
| eval technique=case(
    EventCode=2, "时间戳伪造",
    EventCode=8, "进程注入",
    EventCode=10, "进程访问")
| stats count by technique, SourceImage, Computer
```

## CLI 用法

```bash
python agent.py --evtx-file Sysmon.evtx
python agent.py --evtx-file Security.evtx
```

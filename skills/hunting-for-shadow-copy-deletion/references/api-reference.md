# API 参考：狩猎卷影副本删除

## python-evtx

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml_str = record.xml()       # 事件完整 XML
        ts = record.timestamp()      # datetime 对象
```

## 检测模式

| 模式 | 技术 | 严重性 |
|------|------|--------|
| `vssadmin delete shadows` | T1490 | 严重 |
| `wmic shadowcopy delete` | T1490 | 严重 |
| `bcdedit /set recoveryenabled no` | T1490 | 高 |
| `wbadmin delete catalog` | T1490 | 高 |
| `Win32_ShadowCopy.Delete()` | T1490 | 严重 |

## Splunk SPL

```spl
index=wineventlog (EventCode=4688 OR EventCode=1)
| where match(CommandLine, "(?i)(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete)")
| table _time Computer User CommandLine ParentImage
```

## KQL（Microsoft Sentinel）

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("vssadmin delete shadows", "wmic shadowcopy delete",
    "bcdedit /set", "wbadmin delete catalog")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```

## Sigma 规则格式

```yaml
title: Shadow Copy Deletion
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all:
      - 'delete'
      - 'shadows'
  condition: selection
level: critical
tags:
  - attack.impact
  - attack.t1490
```

# API 参考：狩猎异常网络连接

## 连接分析指标

| 指标 | 阈值 | 严重性 |
|------|------|--------|
| 已知恶意端口（4444、31337） | 任意连接 | 严重 |
| 非标准端口 | 不在常用端口集合中 | 中 |
| 稀有目标地址（< 3 次连接） | 环境中唯一 | 高 |
| 长连接（> 1 小时） | 持续时间 > 3600 秒 | 高 |
| 周期性信标（CV < 0.3） | 低时间间隔方差 | 严重 |

## Splunk SPL——稀有目标地址

```spl
index=firewall action=allowed
| stats dc(src_ip) as src_count count by dest_ip dest_port
| where src_count == 1 AND count < 5
| sort -count
| table dest_ip dest_port count src_count
```

## KQL——非标准端口

```kql
DeviceNetworkEvents
| where RemotePort !in (80, 443, 53, 22, 25, 8080)
| summarize ConnectionCount=count(), dcount(DeviceId) by RemoteIP, RemotePort
| where ConnectionCount < 5
| sort by ConnectionCount asc
```

## Zeek conn.log 分析

```python
from zat.log_to_dataframe import LogToDataFrame
df = LogToDataFrame().create_dataframe("conn.log")
# 过滤稀有外部目标地址
external = df[~df["id.resp_h"].str.startswith(("10.", "172.16.", "192.168."))]
rare = external.groupby("id.resp_h").size().reset_index(name="count")
rare = rare[rare["count"] < 3]
```

## 信标检测

```python
import numpy as np
intervals = np.diff(sorted_timestamps)
cv = np.std(intervals) / np.mean(intervals)
# CV < 0.3 = 高周期性（可能为信标）
```

## Sysmon 事件 ID 3（网络连接）

```xml
<EventData>
  <Data Name="Image">C:\Windows\System32\svchost.exe</Data>
  <Data Name="DestinationIp">203.0.113.50</Data>
  <Data Name="DestinationPort">4444</Data>
</EventData>
```

### 参考资料

- MITRE T1071: https://attack.mitre.org/techniques/T1071/
- MITRE T1571: https://attack.mitre.org/techniques/T1571/
- ZAT: https://github.com/SuperCowPowers/zat
- Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

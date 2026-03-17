# API 参考：PowerShell 脚本块日志分析

## python-evtx 库

### FileHeader
```python
from Evtx.Evtx import FileHeader
with open(evtx_path, "rb") as f:
    fh = FileHeader(f)
    for record in fh.records():
        xml_string = record.xml()  # 返回事件的 XML 字符串
```

### 事件 XML 结构（事件 ID 4104）
```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4104</EventID>
    <TimeCreated SystemTime="2024-01-15T10:30:00.000Z"/>
  </System>
  <EventData>
    <Data Name="MessageNumber">1</Data>
    <Data Name="MessageTotal">3</Data>
    <Data Name="ScriptBlockText">...powershell code...</Data>
    <Data Name="ScriptBlockId">guid-string</Data>
    <Data Name="Path">C:\script.ps1</Data>
  </EventData>
</Event>
```

## lxml etree 解析
```python
from lxml import etree
NS = {"evt": "http://schemas.microsoft.com/win/2004/08/events/event"}
root = etree.fromstring(xml_bytes)
event_id = root.find(".//evt:System/evt:EventID", NS).text
data_elems = root.findall(".//evt:EventData/evt:Data", NS)
for elem in data_elems:
    name = elem.get("Name")
    value = elem.text
```

## 脚本块重建
大型 PowerShell 脚本会拆分到多个事件 4104 条目中：
- `ScriptBlockId`：所有块共享的唯一 GUID
- `MessageNumber`：块的索引（从 1 开始）
- `MessageTotal`：总块数
- 重建方法：按 MessageNumber 顺序拼接各块

## 关键检测模式

| 模式 | MITRE | 风险级别 |
|------|-------|---------|
| `-EncodedCommand` | T1059.001 | 高 |
| `FromBase64String` | T1140 | 高 |
| `Invoke-Expression` / `iex` | T1059.001 | 高 |
| `DownloadString` / `Net.WebClient` | T1105 | 严重 |
| `AmsiUtils` / `amsiInitFailed` | T1562.001 | 严重 |
| `Invoke-Mimikatz` | T1003 | 严重 |
| 高熵（>5.5） | T1027 | 中 |

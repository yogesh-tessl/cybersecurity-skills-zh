# API 参考：使用 EDR 检测凭据转储

## T1003 子技术

| 子技术 | 方法 | 关键证据 |
|--------|------|---------|
| T1003.001 | LSASS 内存 | Sysmon 事件 ID 10，GrantedAccess 掩码 |
| T1003.002 | SAM 注册表 | reg.exe save HKLM\SAM，事件 ID 4656 |
| T1003.003 | NTDS.dit | vssadmin 卷影副本，ntdsutil ifm |
| T1003.004 | LSA Secrets | 注册表 HKLM\SECURITY |
| T1003.005 | 缓存凭据 | SECURITY hive 中的 DCC2 哈希 |
| T1003.006 | DCSync | 事件 ID 4662，复制 GUID |

## python-evtx 库

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Sysmon.evtx") as log:
    for record in log.records():
        xml = record.xml()
        # 解析 EventID、SourceImage、TargetImage、GrantedAccess
```

## LSASS 可疑访问掩码

| GrantedAccess | 含义 |
|---------------|------|
| 0x1010 | PROCESS_VM_READ + QUERY_INFO（Mimikatz） |
| 0x1038 | VM_READ + QUERY_INFO + VM_WRITE |
| 0x1FFFFF | PROCESS_ALL_ACCESS |

## DCSync 复制 GUID

```
DS-Replication-Get-Changes:             1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
DS-Replication-Get-Changes-All:         1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
DS-Replication-Get-Changes-In-Filtered: 89e95b76-444d-4c62-991a-0facbeda640c
```

## Splunk SPL - LSASS 访问检测

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| where NOT match(SourceImage, "(csrss|services|svchost|lsm|MsMpEng)\\.exe$")
| where GrantedAccess IN ("0x1010", "0x1038", "0x1FFFFF")
| table _time SourceImage GrantedAccess Computer SourceUser
```

## KQL - Microsoft Defender for Endpoint

```kql
DeviceProcessEvents
| where FileName in ("mimikatz.exe", "procdump.exe", "nanodump.exe")
   or ProcessCommandLine has_any ("sekurlsa", "lsadump", "MiniDump")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName
```

## CLI 用法

```bash
python agent.py --sysmon-log Sysmon.evtx
python agent.py --security-log Security.evtx
python agent.py --command-log process_audit.log
```

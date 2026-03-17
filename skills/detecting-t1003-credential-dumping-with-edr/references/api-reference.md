# T1003 凭据转储检测——API 参考

## MITRE ATT&CK T1003 子技术

| 子技术 | 名称 | 检测方式 |
|--------|------|---------|
| T1003.001 | LSASS 内存 | Sysmon 事件 10 |
| T1003.002 | SAM 注册表 | 事件 4688 |
| T1003.003 | NTDS.dit | 事件 4688、VSS 事件 |
| T1003.004 | LSA 机密 | 注册表访问 |
| T1003.005 | 缓存域凭据 | 注册表访问 |
| T1003.006 | DCSync | 事件 4662 |

## 凭据转储的 Sysmon 事件

### 事件 ID 10——ProcessAccess
| 字段 | 描述 |
|------|------|
| SourceProcessId | 访问进程的 PID |
| SourceImage | 访问进程的路径 |
| TargetProcessId | 目标进程的 PID（lsass.exe） |
| TargetImage | 目标进程的路径 |
| GrantedAccess | 访问掩码 |

### 可疑访问掩码
| 掩码 | 含义 |
|------|------|
| 0x1010 | QUERY_LIMITED + VM_READ |
| 0x1FFFFF | PROCESS_ALL_ACCESS |
| 0x1410 | QUERY_INFO + VM_READ |
| 0x0040 | DUP_HANDLE |

### 事件 ID 1——ProcessCreate
```xml
<Data Name="Image">C:\tools\mimikatz.exe</Data>
<Data Name="CommandLine">mimikatz.exe "sekurlsa::logonpasswords"</Data>
```

## Windows 安全事件日志

### 事件 4688——进程创建
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688}
```

### 事件 4662——对象访问（DCSync 检测）
```
Properties: {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}  # DS-Replication-Get-Changes
Properties: {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}  # DS-Replication-Get-Changes-All
```

## CrowdStrike Falcon——检测查询

### 搜索凭据访问告警
```http
GET https://api.crowdstrike.com/detects/queries/detects/v1
    ?filter=behaviors.tactic:'Credential Access'
Authorization: Bearer {token}
```

## Microsoft Defender ATP——高级狩猎

### LSASS 访问 KQL
```kql
DeviceProcessEvents
| where FileName == "lsass.exe"
| join kind=inner (
    DeviceProcessEvents
    | where InitiatingProcessFileName !in ("svchost.exe", "csrss.exe")
) on DeviceId
| project Timestamp, DeviceName, InitiatingProcessFileName
```

## Sigma 规则

### LSASS 内存访问
```yaml
title: LSASS Memory Access by Non-System Process
logsource:
    product: windows
    category: process_access
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains:
            - '0x1010'
            - '0x1FFFFF'
    filter:
        SourceImage|endswith:
            - '\svchost.exe'
            - '\csrss.exe'
    condition: selection and not filter
level: critical
```

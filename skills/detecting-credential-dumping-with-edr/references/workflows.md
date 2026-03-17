# 详细狩猎工作流程 - 凭据转储（Credential Dumping）检测

## 阶段 1：LSASS 内存访问狩猎

### 步骤 1.1 - Sysmon 事件 ID 10 分析
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| where NOT match(SourceImage, "(?i)(csrss|svchost|services|lsass|wininit|MsMpEng|MsSense|CrowdStrike)")
| eval suspicious_access=case(
    GrantedAccess="0x1FFFFF", "CRITICAL-全权限访问",
    GrantedAccess="0x1010", "HIGH-VM读取查询",
    GrantedAccess="0x1038", "HIGH-凭据转储掩码",
    GrantedAccess="0x0410", "MEDIUM-查询VM读取",
    1=1, "LOW-其他"
)
| stats count by SourceImage, GrantedAccess, suspicious_access, Computer, User
| sort -count
```

### 步骤 1.2 - Microsoft Defender for Endpoint KQL 查询
```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "OpenProcessApiCall"
| where FileName == "lsass.exe"
| where InitiatingProcessFileName !in~ ("csrss.exe","svchost.exe","services.exe","MsMpEng.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp desc
```

### 步骤 1.3 - CrowdStrike Falcon 查询
```
event_simpleName=ProcessRollup2 TargetProcessImageFileName=lsass.exe
| where ContextProcessImageFileName!="csrss.exe" AND ContextProcessImageFileName!="svchost.exe"
| stats count by ContextProcessImageFileName ComputerName UserName
```

## 阶段 2：SAM/SECURITY 注册表蜂巢访问

### 步骤 2.1 - 注册表保存操作
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)reg\s+(save|export)\s+.*(SAM|SECURITY|SYSTEM)")
| table _time Computer User Image CommandLine ParentImage
```

### 步骤 2.2 - 通过卷影拷贝访问 SAM
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)(vssadmin|wmic)\s+.*(shadow|create)")
| append [
    search index=sysmon EventCode=1
    | where match(CommandLine, "(?i)copy.*\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy")
]
| table _time Computer User CommandLine ParentImage
```

## 阶段 3：DCSync 检测

### 步骤 3.1 - 目录复制监控
```spl
index=wineventlog EventCode=4662
| where match(Properties, "(?i)(1131f6aa|1131f6ad|89e95b76)")
| where NOT match(SubjectUserName, "(?i)(\\$|DomainController)")
| table _time SubjectUserName SubjectDomainName ObjectName Properties
```

需要监控的 GUID：
- `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` = DS-Replication-Get-Changes（目录复制-获取变更）
- `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` = DS-Replication-Get-Changes-All（目录复制-获取所有变更）
- `89e95b76-444d-4c62-991a-0facbeda640c` = DS-Replication-Get-Changes-In-Filtered-Set（目录复制-获取过滤集变更）

### 步骤 3.2 - 非域控制器来源验证
```kql
SecurityEvent
| where EventID == 4662
| where Properties has "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
| where Computer !in (known_domain_controllers)
| project TimeGenerated, Computer, SubjectAccount, SubjectDomainName
```

## 阶段 4：特定工具检测

### 步骤 4.1 - Mimikatz 特征指标
```spl
index=sysmon (EventCode=1 OR EventCode=10)
| where match(CommandLine, "(?i)(sekurlsa|lsadump|kerberos::list|crypto::cng|privilege::debug)")
    OR (EventCode=10 AND TargetImage="*\\lsass.exe" AND GrantedAccess IN ("0x1010","0x1038"))
| table _time EventCode Computer User Image CommandLine GrantedAccess
```

### 步骤 4.2 - Comsvcs.dll MiniDump 检测
```spl
index=sysmon EventCode=1 Image="*\\rundll32.exe"
| where match(CommandLine, "(?i)comsvcs.*MiniDump")
| table _time Computer User CommandLine ParentImage
```

### 步骤 4.3 - ProcDump LSASS 检测
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)procdump.*(-ma|-accepteula).*lsass")
| table _time Computer User CommandLine ParentImage
```

## 阶段 5：关联分析与影响评估

### 步骤 5.1 - 凭据转储后的横向移动
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" GrantedAccess IN ("0x1010","0x1038","0x1FFFFF")
| rename Computer as src_host
| join src_host [
    search index=wineventlog EventCode=4624 Logon_Type=3
    | rename Computer as src_host
]
| table _time src_host User SourceImage dest_host
```

### 步骤 5.2 - 时间线构建
构建关联以下事件的时间线：
1. 初始 LSASS 访问事件（凭据转储）
2. 后续认证事件（哈希传递/票据传递）
3. 横向移动至新主机
4. 在新主机上的进一步凭据转储

## 阶段 6：报告

### 关键指标
- 存在 LSASS 访问异常的独立主机数量
- 识别出的工具（已知工具 vs. 自定义工具）
- 可能已失陷的账户
- 横向移动范围
- 初始转储到最后检测到活动的时间跨度

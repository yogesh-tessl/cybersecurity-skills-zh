# 详细狩猎工作流程 - T1003 凭据转储（Credential Dumping）

## 阶段 1：LSASS 内存访问检测

### 步骤 1.1 - Sysmon 事件 10 分析
```spl
index=sysmon EventCode=10
| where match(TargetImage, "(?i)lsass\.exe$")
| where NOT match(SourceImage, "(?i)(csrss|lsass|svchost|MsMpEng|WmiPrvSE|SecurityHealthService|smartscreen)\.exe$")
| stats count values(GrantedAccess) as access_masks by SourceImage Computer
| sort -count
```

### 步骤 1.2 - EDR LSASS 告警
```kql
AlertInfo
| where Title has_any ("LSASS", "credential", "Mimikatz")
| join AlertEvidence on AlertId
| project Timestamp, Title, DeviceName, FileName, ProcessCommandLine
```

## 阶段 2：凭据工具检测

### 步骤 2.1 - 已知工具命令行
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)(sekurlsa|lsadump|kerberos::list|crypto::certificates|privilege::debug)")
    OR match(OriginalFileName, "(?i)mimikatz")
    OR (match(CommandLine, "(?i)procdump") AND match(CommandLine, "(?i)lsass"))
    OR match(CommandLine, "(?i)comsvcs.*MiniDump")
| table _time Computer User Image CommandLine Hashes
```

### 步骤 2.2 - NTDS.dit 提取
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)(vssadmin.*create\s+shadow|wmic\s+shadowcopy|ntdsutil.*ifm|esentutl.*ntds)")
| table _time Computer User CommandLine ParentImage
```

### 步骤 2.3 - 注册表配置单元导出
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)reg\s+(save|export)\s+hklm\\\\(sam|security|system)")
| table _time Computer User CommandLine
```

## 阶段 3：转储后横向移动检测

### 步骤 3.1 - 哈希传递（Pass-the-Hash）检测
```spl
index=wineventlog EventCode=4624 LogonType=9
| where AuthenticationPackageName="Negotiate"
| table _time TargetUserName IpAddress WorkstationName LogonProcessName
```

### 步骤 3.2 - 转储后的可疑远程登录
```spl
index=wineventlog EventCode=4624 LogonType=3
| where _time > [credential_dump_timestamp]
| stats count by TargetUserName IpAddress WorkstationName
| sort -count
```

## 阶段 4：响应动作
1. 隔离受影响的终端
2. 重置可能在失陷系统上的所有凭据
3. 如怀疑域级别失陷，轮换 KRBTGT 密码
4. 启用 Credential Guard 和 RunAsPPL
5. 部署 ASR 规则保护 LSASS

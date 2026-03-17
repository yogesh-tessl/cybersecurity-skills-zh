# 详细狩猎工作流程 - Windows 持久化（Persistence）机制

## 阶段 1：注册表持久化狩猎

### 步骤 1.1 - Run 键监控
```spl
index=sysmon (EventCode=12 OR EventCode=13)
| where match(TargetObject, "(?i)\\\\CurrentVersion\\\\(Run|RunOnce|Policies\\\\Explorer\\\\Run)")
| table _time Computer User EventType TargetObject Details Image
| sort -_time
```

### 步骤 1.2 - Winlogon 修改
```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)\\\\Winlogon\\\\(Shell|Userinit|Notify)")
| table _time Computer User TargetObject Details Image
```

### 步骤 1.3 - IFEO 注入
```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)Image File Execution Options.*\\\\(Debugger|GlobalFlag)")
| table _time Computer User TargetObject Details Image
```

### 步骤 1.4 - KQL 注册表持久化查询
```kql
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where RegistryKey has_any ("CurrentVersion\\Run","Winlogon\\Shell","Image File Execution Options")
| where ActionType in ("RegistryValueSet","RegistryKeyCreated")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## 阶段 2：服务持久化狩猎

### 步骤 2.1 - 新服务安装
```spl
index=wineventlog (EventCode=7045 OR EventCode=4697)
| where NOT match(Service_File_Name, "(?i)(windows|program files|system32)")
| table _time Computer Service_Name Service_File_Name Service_Start_Type Service_Account
| sort -_time
```

### 步骤 2.2 - 服务二进制路径异常
```spl
index=wineventlog EventCode=7045
| where match(Service_File_Name, "(?i)(temp|appdata|public|programdata|users)")
    OR match(Service_File_Name, "(?i)(powershell|cmd\.exe|wscript|cscript|mshta)")
| table _time Computer Service_Name Service_File_Name
```

## 阶段 3：WMI 持久化狩猎

### 步骤 3.1 - WMI 事件订阅
```spl
index=sysmon (EventCode=19 OR EventCode=20 OR EventCode=21)
| table _time Computer User EventType Operation Destination Consumer Filter
| sort -_time
```

### 步骤 3.2 - PowerShell WMI 创建
```spl
index=sysmon EventCode=1 Image="*\\powershell.exe"
| where match(CommandLine, "(?i)(Register-WmiEvent|Set-WmiInstance|__EventFilter|CommandLineEventConsumer)")
| table _time Computer User CommandLine
```

## 阶段 4：COM 劫持

### 步骤 4.1 - InprocServer32 修改
```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)\\\\InprocServer32\\\\$")
| where NOT match(Details, "(?i)(system32|syswow64|program files|windows)")
| table _time Computer User TargetObject Details Image
```

## 阶段 5：计划任务持久化

### 步骤 5.1 - 新建计划任务
```spl
index=wineventlog (EventCode=4698 OR source="Microsoft-Windows-TaskScheduler/Operational" EventCode=106)
| table _time Computer User Task_Name Task_Content
| sort -_time
```

## 阶段 6：交叉验证与确认

### 步骤 6.1 - Autoruns 对比
- 从参考系统导出 Autoruns 数据：`autorunsc.exe -a * -c -h -s -v -vt > autoruns_baseline.csv`
- 从可疑系统导出：`autorunsc.exe -a * -c -h -s -v -vt > autoruns_current.csv`
- 差异比对两份输出以发现新增条目

### 步骤 6.2 - 验证二进制签名
对每个可疑持久化条目：
1. 检查数字签名有效性
2. 对照威胁情报验证文件哈希
3. 检查 VirusTotal 信誉
4. 使用 YARA 规则进行分析
5. 如有需要则提交至沙箱

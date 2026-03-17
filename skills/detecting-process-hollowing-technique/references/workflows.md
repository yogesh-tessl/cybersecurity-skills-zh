# 详细狩猎工作流程 - 进程镂空（Process Hollowing）检测

## 阶段 1：基于 Sysmon 的检测

### 步骤 1.1 - 进程篡改事件（Sysmon v13+）
```spl
index=sysmon EventCode=25
| table _time Computer User Image Type
| sort -_time
```

### 步骤 1.2 - 可疑进程创建模式
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(svchost|explorer|rundll32|dllhost|conhost|taskhost)\.exe$")
| where NOT match(ParentImage, "(?i)(services\.exe|explorer\.exe|svchost\.exe|userinit\.exe|winlogon\.exe)")
| table _time Computer User Image ParentImage CommandLine
```

### 步骤 1.3 - Microsoft Defender for Endpoint KQL ProcessTampering 检测
```kql
DeviceEvents
| where ActionType == "ProcessTampering"
| project Timestamp, DeviceName, FileName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp desc
```

## 阶段 2：父子进程关系验证

### 步骤 2.1 - 无效的父子进程关系
已知合法的父子进程对：
- services.exe -> svchost.exe
- explorer.exe -> 用户应用程序
- winlogon.exe -> userinit.exe
- svchost.exe -> 特定服务子进程

```spl
index=sysmon EventCode=1
| eval expected_parent=case(
    match(Image,"(?i)svchost\.exe$"), "services.exe",
    match(Image,"(?i)taskhost\.exe$"), "svchost.exe",
    match(Image,"(?i)userinit\.exe$"), "winlogon.exe",
    match(Image,"(?i)smss\.exe$"), "System",
    1=1, "any"
)
| eval parent_name=mvindex(split(ParentImage,"\\"),-1)
| where expected_parent!="any" AND NOT match(parent_name, expected_parent)
| table _time Computer Image ParentImage expected_parent parent_name CommandLine
```

## 阶段 3：内存分析

### 步骤 3.1 - pe-sieve 扫描
```powershell
# 扫描所有进程以检测进程镂空
Get-Process | ForEach-Object {
    $pid = $_.Id
    & pe-sieve64.exe /pid $pid /shellc /dmode 1 /json
}
```

### 步骤 3.2 - Hollows Hunter 全量扫描
```powershell
# 运行 Hollows Hunter 进行自动化检测
hollows_hunter64.exe /loop /json /dir C:\hunt_output
```

### 步骤 3.3 - Volatility Malfind
```bash
# 检测注入/修改的进程内存
python vol.py -f memory.raw windows.malfind

# 转储可疑进程
python vol.py -f memory.raw windows.pslist --dump
```

## 阶段 4：行为分析

### 步骤 4.1 - 进程行为不一致检测
查找网络/文件行为与其身份不符的进程：
```spl
index=sysmon EventCode=3
| where match(Image, "(?i)(svchost|dllhost|taskhost|conhost)\.exe$")
| where NOT match(DestinationIp, "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)")
| where DestinationPort NOT IN (53, 80, 443, 123)
| stats count by Image DestinationIp DestinationPort Computer
```

### 步骤 4.2 - 镂空进程 C2 指标
```spl
index=sysmon EventCode=3
| where match(Image, "(?i)(svchost|explorer|rundll32)\.exe$")
| bin _time span=1s
| streamstats current=f last(_time) as prev by Image Computer DestinationIp
| eval interval=_time-prev
| stats count avg(interval) as avg_interval stdev(interval) as sd by Image Computer DestinationIp
| eval cv=sd/avg_interval
| where cv < 0.3 AND count > 20
```

## 阶段 5：API 调用监控

### 步骤 5.1 - 关键 API 调用序列
监控以下特定 API 调用链：
1. `CreateProcessW` / `CreateProcessA`，带 `CREATE_SUSPENDED`（0x00000004）标志
2. `NtUnmapViewOfSection` / `ZwUnmapViewOfSection`
3. `VirtualAllocEx`，带 `PAGE_EXECUTE_READWRITE`
4. `WriteProcessMemory`
5. `SetThreadContext` / `NtSetContextThread`
6. `ResumeThread` / `NtResumeThread`

### 步骤 5.2 - 通过 ETW 检测进程镂空
```powershell
# 通过 ETW 监控可疑 API 模式
# 需要提升权限
$session = New-EtwTraceSession -Name "ProcessHollowHunt"
Add-EtwTraceProvider -SessionName "ProcessHollowHunt" `
    -Guid "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}" `
    -Level 5
```

# 凭据转储检测 API 参考

## Sysmon 事件 ID 10 - 进程访问（ProcessAccess）

### 关键字段
```
SourceImage       - 访问 LSASS 的进程
SourceProcessId   - 访问进程的 PID
TargetImage       - 应为 C:\Windows\System32\lsass.exe
GrantedAccess     - 访问权限位掩码
CallTrace         - 访问的 DLL 调用栈
```

### 可疑 GrantedAccess 值
| 值 | 含义 | 关联工具 |
|----|------|---------|
| 0x1010 | VM_READ + QUERY_LIMITED | Mimikatz |
| 0x1410 | VM_READ + QUERY_INFO | ProcDump |
| 0x1FFFFF | PROCESS_ALL_ACCESS | 各类转储工具 |
| 0x1438 | VM_READ + QUERY + DUP_HANDLE | Cobalt Strike |
| 0x40 | DUP_HANDLE only | 句柄复制 |

## Sysmon 事件 ID 1 - 进程创建（Process Creation）

### 凭据窃取命令行模式
```
# SAM 注册表导出
reg save hklm\sam C:\temp\sam.hiv
reg save hklm\security C:\temp\security.hiv
reg save hklm\system C:\temp\system.hiv

# comsvcs.dll LSASS 转储
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <lsass_pid> dump.bin full

# NTDS.dit 提取
ntdsutil "activate instance ntds" ifm "create full C:\temp"
vssadmin create shadow /for=C:
```

## Splunk SPL 查询

### LSASS 访问检测
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
  GrantedAccess IN ("0x1010","0x1FFFFF","0x1410","0x1438")
  SourceImage!="*\\csrss.exe" SourceImage!="*\\svchost.exe"
| stats count by SourceImage, GrantedAccess, Computer, User
| sort -count
```

### comsvcs.dll MiniDump 检测
```spl
index=sysmon EventCode=1
  (CommandLine="*comsvcs*MiniDump*" OR CommandLine="*comsvcs*#24*")
| table _time, Computer, User, ParentImage, CommandLine
```

### SAM/SECURITY 注册表导出检测
```spl
index=sysmon EventCode=1 Image="*\\reg.exe"
  (CommandLine="*save*hklm\\sam*" OR CommandLine="*save*hklm\\security*")
| table _time, Computer, User, CommandLine
```

## Elastic / KQL 查询

### Elastic 中的 LSASS 访问
```kql
event.code: "10" AND
  winlog.event_data.TargetImage: *lsass.exe AND
  winlog.event_data.GrantedAccess: ("0x1010" OR "0x1FFFFF")
```

### 含凭据窃取命令的进程创建
```kql
event.code: "1" AND
  (process.command_line: *comsvcs*MiniDump* OR
   process.command_line: *reg*save*hklm\\sam*)
```

## MITRE ATT&CK 映射

| 子技术 | ID | 检测方法 |
|--------|-----|---------|
| LSASS 内存 | T1003.001 | Sysmon EID 10 GrantedAccess |
| 安全账户管理器（SAM） | T1003.002 | reg.exe save 命令 |
| NTDS | T1003.003 | ntdsutil / vssadmin 命令 |
| DCSync | T1003.006 | 事件 ID 4662 含复制 GUID |

## CLI 用法

```bash
# 分析 Sysmon XML 导出文件
python agent.py --sysmon-xml sysmon_events.xml --output cred_report.json

# 打印 Splunk 检测查询
python agent.py --show-splunk
```

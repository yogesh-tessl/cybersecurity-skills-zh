# 进程注入检测 API 参考

## Sysmon 事件 ID 8 — CreateRemoteThread

```xml
<EventID>8</EventID>
<Data Name="SourceImage">C:\Users\attacker\malware.exe</Data>
<Data Name="TargetImage">C:\Windows\System32\svchost.exe</Data>
<Data Name="StartFunction">LoadLibraryA</Data>
<Data Name="StartModule">C:\Users\attacker\evil.dll</Data>
<Data Name="NewThreadId">12345</Data>
<Data Name="SourceProcessId">1234</Data>
<Data Name="TargetProcessId">5678</Data>
```

## Sysmon 事件 ID 10 — ProcessAccess

```xml
<EventID>10</EventID>
<Data Name="SourceImage">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
<Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
<Data Name="GrantedAccess">0x1F0FFF</Data>
<Data Name="SourceProcessId">4444</Data>
<Data Name="TargetProcessId">680</Data>
```

## 危险访问权限掩码

| 十六进制值 | 含义 | 风险 |
|-----------|------|------|
| `0x1F0FFF` | PROCESS_ALL_ACCESS | 严重 |
| `0x0020` | PROCESS_VM_WRITE | 高 |
| `0x0008` | PROCESS_VM_OPERATION | 高 |
| `0x0002` | PROCESS_CREATE_THREAD | 高 |
| `0x001A` | VM_WRITE + VM_OPERATION + CREATE_THREAD | 严重 |
| `0x143A` | 经典注入权限组合 | 严重 |
| `0x0040` | PROCESS_DUP_HANDLE | 中 |
| `0x0010` | PROCESS_VM_READ | 低 |

## 用于注入检测的 Sysmon 配置

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <!-- CreateRemoteThread -->
    <CreateRemoteThread onmatch="exclude">
      <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
    </CreateRemoteThread>

    <!-- 对 LSASS 的 ProcessAccess -->
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
    </ProcessAccess>
  </EventFiltering>
</Sysmon>
```

## Splunk 检测查询

```spl
# 来自 Office 应用的 CreateRemoteThread
index=sysmon EventCode=8
| where match(SourceImage, "(?i)(winword|excel|powerpnt|outlook)\.exe$")
| table _time SourceImage TargetImage StartFunction User

# 对 LSASS 的可疑 ProcessAccess
index=sysmon EventCode=10 TargetImage="*lsass.exe"
  GrantedAccess IN ("0x1F0FFF", "0x143A", "0x001A")
| where NOT match(SourceImage, "(?i)(csrss|MsMpEng|avp)\.exe$")
| stats count by SourceImage GrantedAccess
```

## MITRE ATT&CK T1055 子技术

| ID | 名称 | API 调用 |
|----|------|---------|
| T1055.001 | DLL 注入 | CreateRemoteThread、LoadLibrary |
| T1055.002 | PE 注入 | VirtualAllocEx、WriteProcessMemory |
| T1055.003 | 线程执行劫持 | SuspendThread、SetThreadContext |
| T1055.004 | APC 注入 | QueueUserAPC |
| T1055.005 | 线程本地存储 | TLS 回调 |
| T1055.012 | 进程空洞化 | NtUnmapViewOfSection、WriteProcessMemory |

## Atomic Red Team 测试

```bash
# T1055.001 - 通过 CreateRemoteThread 进行 DLL 注入
Invoke-AtomicTest T1055.001

# T1055.012 - 进程空洞化
Invoke-AtomicTest T1055.012
```

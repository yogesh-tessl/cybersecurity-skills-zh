# 标准与参考资料 - T1055 进程注入检测

## MITRE ATT&CK 进程注入子技术

| 子技术编号 | 名称 | API 调用 | Sysmon 检测 |
|--------------|------|-----------|-----------------|
| T1055.001 | Dynamic-link Library Injection | VirtualAllocEx, WriteProcessMemory, CreateRemoteThread | Event 8, 10 |
| T1055.002 | Portable Executable Injection | VirtualAllocEx, WriteProcessMemory, SetThreadContext | Event 10 |
| T1055.003 | Thread Execution Hijacking | SuspendThread, SetThreadContext, ResumeThread | Event 10 |
| T1055.004 | Asynchronous Procedure Call | OpenThread, QueueUserAPC | Event 10 |
| T1055.005 | Thread Local Storage | TLS 回调操纵 | Event 10 |
| T1055.012 | Process Hollowing | CreateProcess (SUSPENDED), NtUnmapViewOfSection, WriteProcessMemory | Event 25, 10 |
| T1055.013 | Process Doppelganging | NtCreateTransaction, NtCreateSection, NtRollbackTransaction | Event 25 |
| T1055.015 | ListPlanting | SendMessage 设置列表项文本 | Sysmon 覆盖有限 |

## 注入检测的关键 Sysmon 事件

| 事件 ID | 名称 | 检测价值 |
|----------|------|----------------|
| 1 | Process Create | 对原始进程建立基线 |
| 7 | Image Loaded | 检测来自异常路径的 DLL 注入 |
| 8 | CreateRemoteThread | 主要注入指标 |
| 10 | ProcessAccess | 跨进程句柄获取 |
| 25 | ProcessTampering | 进程镂空检测（Sysmon 13+） |

## ProcessAccess 授权访问掩码

| 访问掩码 | 权限 | 风险 |
|-------------|------------|------|
| 0x1FFFFF | PROCESS_ALL_ACCESS | 严重 - 完整进程控制 |
| 0x1F3FFF | 近乎所有访问权限 | 严重 |
| 0x0040 | PROCESS_VM_READ | 中等 - 凭据转储 |
| 0x0020 | PROCESS_VM_WRITE | 高 - 内存修改 |
| 0x0008 | PROCESS_VM_OPERATION | 高 - 内存分配 |
| 0x0002 | PROCESS_CREATE_THREAD | 高 - 线程创建 |
| 0x143A | Mimikatz 使用的组合 | 严重 |

## 常见注入目标

| 进程 | 被选中原因 |
|---------|-------------|
| svchost.exe | 实例众多、有网络访问权限、权限较高 |
| explorer.exe | 用户上下文、始终运行、有网络访问 |
| lsass.exe | 凭据访问（与 T1003 重叠） |
| winlogon.exe | SYSTEM 权限、始终运行 |
| spoolsv.exe | SYSTEM 权限、监控较少 |
| dllhost.exe | COM 代理、经常被忽视 |
| RuntimeBroker.exe | 现代 Windows 中常见、较少被审查 |

## 注入检测的推荐 Sysmon 配置

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="ProcessInjection" groupRelation="or">
      <CreateRemoteThread onmatch="exclude">
        <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
      </CreateRemoteThread>
      <ProcessAccess onmatch="include">
        <GrantedAccess condition="is">0x1FFFFF</GrantedAccess>
        <GrantedAccess condition="is">0x1F3FFF</GrantedAccess>
        <GrantedAccess condition="is">0x143A</GrantedAccess>
      </ProcessAccess>
      <ProcessTampering onmatch="include">
        <Type condition="is">Image is replaced</Type>
      </ProcessTampering>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

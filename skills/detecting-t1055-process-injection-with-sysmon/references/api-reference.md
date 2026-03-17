# T1055 进程注入检测——API 参考（Sysmon）

## MITRE ATT&CK T1055 子技术

| 子技术 | 方法 | Sysmon 事件 |
|--------|------|------------|
| T1055.001 | DLL 注入 | 事件 7、8、10 |
| T1055.002 | PE 注入 | 事件 8、10 |
| T1055.003 | 线程执行劫持 | 事件 8 |
| T1055.004 | 异步过程调用 | 事件 8、10 |
| T1055.005 | 线程本地存储 | 事件 8 |
| T1055.012 | 进程镂空 | 事件 1、10、25 |

## Sysmon 事件 ID

### 事件 8——CreateRemoteThread
| 字段 | 索引 | 描述 |
|------|------|------|
| SourceProcessGuid | 1 | 注入进程的 GUID |
| SourceProcessId | 2 | 注入进程的 PID |
| SourceImage | 4 | 注入二进制文件的路径 |
| TargetProcessGuid | 5 | 目标进程的 GUID |
| TargetProcessId | 6 | 目标进程的 PID |
| TargetImage | 7 | 目标二进制文件的路径 |
| StartAddress | 8 | 线程起始地址 |
| StartFunction | 9 | 线程入口函数 |

### 事件 10——ProcessAccess
| 字段 | 索引 | 描述 |
|------|------|------|
| SourceProcessId | 3 | 访问方 PID |
| SourceImage | 4 | 访问方二进制路径 |
| TargetProcessId | 7 | 被访问 PID |
| TargetImage | 8 | 被访问二进制路径 |
| GrantedAccess | 10 | 访问权限掩码 |

### 事件 7——镜像加载
| 字段 | 索引 | 描述 |
|------|------|------|
| Image | 3 | 加载 DLL 的进程 |
| ImageLoaded | 5 | DLL 路径 |
| Signed | 6 | 签名状态 |
| SignatureStatus | 8 | 有效/无效/未知 |

## 进程访问掩码

| 掩码 | 权限 | 注入用途 |
|------|------|---------|
| 0x0008 | PROCESS_VM_OPERATION | VirtualAllocEx |
| 0x0010 | PROCESS_VM_READ | ReadProcessMemory |
| 0x0020 | PROCESS_VM_WRITE | WriteProcessMemory |
| 0x0800 | PROCESS_SUSPEND_RESUME | 进程镂空 |
| 0x001F0FFF | PROCESS_ALL_ACCESS | 完全控制 |

## 注入检测的 Sysmon 配置
```xml
<Sysmon>
  <EventFiltering>
    <ProcessAccess onmatch="include">
      <GrantedAccess condition="is">0x1F0FFF</GrantedAccess>
      <GrantedAccess condition="is">0x001F0FFF</GrantedAccess>
    </ProcessAccess>
    <CreateRemoteThread onmatch="exclude">
      <SourceImage condition="is">C:\Windows\System32\svchost.exe</SourceImage>
    </CreateRemoteThread>
  </EventFiltering>
</Sysmon>
```

## Sigma 规则示例
```yaml
title: CreateRemoteThread into System Process
logsource:
    product: windows
    category: create_remote_thread
detection:
    selection:
        TargetImage|endswith:
            - '\svchost.exe'
            - '\explorer.exe'
            - '\lsass.exe'
    filter:
        SourceImage|startswith: 'C:\Windows\System32\'
    condition: selection and not filter
level: critical
```

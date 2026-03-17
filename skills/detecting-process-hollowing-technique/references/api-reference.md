# 检测进程镂空技术——API 参考

## 进程镂空 API 调用序列

| 步骤 | API 调用 | 用途 |
|------|---------|------|
| 1 | CreateProcess(SUSPENDED) | 以挂起状态创建目标进程 |
| 2 | NtUnmapViewOfSection | 取消映射合法代码 |
| 3 | VirtualAllocEx | 为 payload 分配内存 |
| 4 | WriteProcessMemory | 写入恶意代码 |
| 5 | SetThreadContext | 重定向执行流 |
| 6 | ResumeThread | 执行 payload |

## 常被镂空的进程

| 进程 | 原因 |
|------|------|
| svchost.exe | 受信任、始终运行 |
| explorer.exe | UI 进程 |
| notepad.exe | 简单、少有监控 |
| dllhost.exe | COM 代理 |

## Sysmon 检测事件

| 事件 ID | 检测内容 |
|---------|---------|
| 1 | 可疑父子进程关系 |
| 8 | 向被镂空目标创建远程线程 |
| 10 | 以 PROCESS_ALL_ACCESS 访问进程 |

## Splunk SPL

```spl
index=sysmon EventCode=10
| where TargetImage IN ("*\svchost.exe","*\explorer.exe")
| where GrantedAccess IN ("0x1FFFFF","0x1F3FFF")
| table _time SourceImage TargetImage GrantedAccess Computer
```

## CLI 使用方法

```bash
python agent.py --sysmon-log Sysmon.evtx
```

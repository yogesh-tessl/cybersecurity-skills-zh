# 进程注入检测 API 参考

## Volatility 3 插件

```bash
# 检测注入代码（RWX 内存、非镜像 VAD 中的 PE 头）
vol3 -f memory.dmp windows.malfind
vol3 -f memory.dmp windows.malfind --pid 1234

# 列出进程
vol3 -f memory.dmp windows.pslist

# 扫描隐藏进程
vol3 -f memory.dmp windows.psscan

# 列出进程的 DLL
vol3 -f memory.dmp windows.dlllist --pid 1234

# 转储注入代码
vol3 -f memory.dmp windows.malfind --dump --pid 1234

# 列出线程
vol3 -f memory.dmp windows.threads --pid 1234

# VAD 树（内存区域）
vol3 -f memory.dmp windows.vadinfo --pid 1234
```

## 注入技术与 API 序列

| 技术 | API 序列 |
|------|---------|
| 经典 DLL 注入 | OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread |
| 进程空洞化 | CreateProcess(SUSPENDED) -> NtUnmapViewOfSection -> WriteProcessMemory -> ResumeThread |
| APC 注入 | OpenThread -> VirtualAllocEx -> WriteProcessMemory -> QueueUserAPC |
| 反射式 DLL 注入 | VirtualAlloc -> memcpy -> CreateThread（进程内） |
| 线程劫持 | OpenThread -> SuspendThread -> SetThreadContext -> ResumeThread |

## 用于注入检测的 Sysmon 事件 ID

| 事件 ID | 名称 | 相关性 |
|---------|------|--------|
| 1 | ProcessCreate | 空洞化进程创建（SUSPENDED 状态） |
| 7 | ImageLoaded | 反射式 DLL 加载（未签名） |
| 8 | CreateRemoteThread | 经典注入指标 |
| 10 | ProcessAccess | PROCESS_VM_WRITE + PROCESS_CREATE_THREAD |
| 25 | ProcessTampering | 映像文件被替换（空洞化） |

## 用于注入检测的 Sysmon 配置

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessAccess onmatch="include">
      <GrantedAccess condition="is">0x1F0FFF</GrantedAccess>
      <GrantedAccess condition="is">0x1FFFFF</GrantedAccess>
    </ProcessAccess>
    <CreateRemoteThread onmatch="exclude">
      <SourceImage condition="is">C:\Windows\System32\csrss.exe</SourceImage>
    </CreateRemoteThread>
  </EventFiltering>
</Sysmon>
```

## python-evtx 用法

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Sysmon.evtx") as log:
    for record in log.records():
        xml = record.xml()
        if "<EventID>8</EventID>" in xml:
            print("CreateRemoteThread:", record.timestamp())
```

## 可疑父子进程关系

| 父进程 | 子进程 | 指标 |
|--------|--------|------|
| winword.exe | cmd.exe, powershell.exe | 宏执行 |
| svchost.exe | cmd.exe, powershell.exe | 基于服务的注入 |
| explorer.exe | mshta.exe | COM 劫持 / LNK 滥用 |
| outlook.exe | powershell.exe | 邮件宏执行 |

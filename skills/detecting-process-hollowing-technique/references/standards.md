# 标准与参考资料 - 进程镂空检测

## MITRE ATT&CK 映射

### T1055.012 - 进程注入：进程镂空（Process Hollowing）
- **战术**: 防御规避（TA0005）、权限提升（TA0004）
- **平台**: Windows
- **数据源**: 进程修改、OS API 执行、进程访问

### 相关进程注入子技术
| 子技术编号 | 名称 |
|---------------|------|
| T1055.001 | Dynamic-link Library Injection |
| T1055.002 | Portable Executable Injection |
| T1055.003 | Thread Execution Hijacking |
| T1055.004 | Asynchronous Procedure Call |
| T1055.005 | Thread Local Storage |
| T1055.008 | Ptrace System Calls |
| T1055.009 | Proc Memory |
| T1055.011 | Extra Window Memory Injection |
| T1055.012 | Process Hollowing |
| T1055.013 | Process Doppelganging |
| T1055.014 | VDSO Hijacking |
| T1055.015 | ListPlanting |

## 进程镂空 API 调用序列

```
1. CreateProcess(CREATE_SUSPENDED)     -> 以挂起状态创建目标进程
2. NtQueryInformationProcess           -> 获取 PEB 地址
3. ReadProcessMemory(PEB)              -> 从 PEB 读取镜像基址
4. NtUnmapViewOfSection(ImageBase)     -> 取消映射原始镜像
5. VirtualAllocEx(ImageBase, size)     -> 在相同基址分配内存
6. WriteProcessMemory(PE headers)      -> 写入恶意 PE 头
7. WriteProcessMemory(PE sections)     -> 写入恶意代码段
8. SetThreadContext(EntryPoint)        -> 设置新的入口点
9. ResumeThread                        -> 以恶意代码恢复执行
```

## 检测数据源

| 来源 | 事件/指标 | 描述 |
|--------|----------------|-------------|
| Sysmon Event 1 | Process Create | 具有可疑父进程的进程创建 |
| Sysmon Event 8 | CreateRemoteThread | 目标进程中的远程线程 |
| Sysmon Event 25 | ProcessTampering | 镜像文件被替换（Sysmon v13+） |
| ETW | Microsoft-Windows-Kernel-Process | 内核级进程事件 |
| MDE | ProcessTampering | 进程镂空检测的告警类型 |
| Memory | Malfind | 用于注入代码检测的 Volatility 插件 |
| Memory | VAD analysis | 虚拟地址描述符（VAD）异常 |

## Volatility 取证命令

```bash
# 检测注入/镂空的进程
volatility -f memory.dmp --profile=Win10x64 malfind

# 对比进程内存与磁盘镜像
volatility -f memory.dmp --profile=Win10x64 procdump -p <PID> -D ./dump/

# 分析进程内存段
volatility -f memory.dmp --profile=Win10x64 vadinfo -p <PID>

# 检查进程镜像路径与已加载模块
volatility -f memory.dmp --profile=Win10x64 dlllist -p <PID>
```

## 使用进程镂空的已知恶意软件

| 恶意软件 | 目标进程 | 备注 |
|---------|---------------|-------|
| Emotet | 多种进程 | 用于持久化的进程镂空 |
| TrickBot | svchost.exe | 镂空 svchost 用于 C2 |
| Dridex | explorer.exe | 金融木马 |
| FormBook | 多种进程 | 使用进程镂空的信息窃取木马 |
| AgentTesla | RegAsm.exe, MSBuild.exe | 针对 .NET 进程 |
| Remcos | 常见实用程序 | 使用进程镂空的 RAT |
| NanoCore | 多种进程 | 具有进程镂空能力的 RAT |
| AsyncRAT | 多种 .NET 进程 | 开源 RAT |

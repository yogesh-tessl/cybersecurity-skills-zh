# 标准与参考 - DLL 侧加载攻击检测

## MITRE ATT&CK 映射

### T1574.002 - 劫持执行流：DLL 侧加载（DLL Side-Loading）
- **战术**：持久化（TA0003）、权限提升（TA0004）、防御规避（TA0005）
- **平台**：Windows
- **数据源**：文件监控、DLL 监控、进程监控

### 相关技术
| 技术 | 名称 |
|-----------|------|
| T1574.001 | DLL 搜索顺序劫持 |
| T1574.006 | 动态链接器劫持 |
| T1574.008 | 按搜索顺序进行路径拦截 |
| T1574.009 | 通过未加引号服务路径进行路径拦截 |
| T1574.011 | 服务注册表权限弱点 |
| T1574.012 | COR_PROFILER |

## Windows DLL 搜索顺序

1. 可执行文件目录（或 SetDllDirectory 指定的目录）
2. System32 目录
3. 16 位系统目录
4. Windows 目录
5. 当前工作目录
6. PATH 环境变量目录

## 已知易受攻击的应用程序

| 应用程序 | 易受攻击的 DLL | 厂商 | 备注 |
|-------------|---------------|--------|-------|
| OneDriveUpdater.exe | version.dll | Microsoft | 常被 APT 滥用 |
| Teams.exe | CRYPTSP.dll | Microsoft | 侧加载目标 |
| DismHost.exe | dismcore.dll | Microsoft | 签名二进制侧加载 |
| MpCmdRun.exe | mpclient.dll | Microsoft | AV 二进制滥用 |
| WerFault.exe | dbgcore.dll | Microsoft | 错误处理程序滥用 |
| Grammarly | 各类 DLL | Grammarly | 用户空间应用程序 |
| Zoom | 各类 DLL | Zoom | 会议应用程序 |

## 检测数据源

| 来源 | 事件 | 用途 |
|--------|-------|---------|
| Sysmon Event 7 | 镜像加载 | 带哈希和签名的 DLL 加载 |
| Sysmon Event 1 | 进程创建 | 应用程序启动位置 |
| Windows Security 4688 | 进程创建 | 命令行监控 |
| ETW | DLL 加载事件 | 内核级 DLL 跟踪 |
| MDE | DeviceImageLoadEvents | DLL 加载遥测 |

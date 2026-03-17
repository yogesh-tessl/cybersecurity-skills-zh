# 标准与参考资料 - T1003 凭据转储检测

## MITRE ATT&CK 凭据转储子技术

| 子技术编号 | 目标 | 常用工具 | 主要检测方法 |
|--------------|--------|-------------|-------------------|
| T1003.001 | LSASS 内存 | Mimikatz, ProcDump, comsvcs.dll | Sysmon Event 10，EDR LSASS 告警 |
| T1003.002 | SAM 数据库 | reg save, Mimikatz | 注册表访问审计 |
| T1003.003 | NTDS.dit | ntdsutil, vssadmin, secretsdump | VSS 创建 + 文件访问 |
| T1003.004 | LSA Secrets | Mimikatz, reg save | SECURITY 注册表 hive 访问 |
| T1003.005 | 缓存域凭据 | Mimikatz, cachedump | SECURITY hive 访问 |
| T1003.006 | DCSync | Mimikatz, Impacket | 事件 4662 复制 GUID |

## 凭据转储的 LSASS 访问掩码

| 访问掩码 | 含义 | 风险等级 |
|-------------|---------|-----------|
| 0x1FFFFF | PROCESS_ALL_ACCESS | 严重 |
| 0x1F3FFF | 近乎完整的访问权限 | 严重 |
| 0x143A | Mimikatz 典型访问 | 严重 |
| 0x1F0FFF | 完整访问（除同步外） | 严重 |
| 0x0040 | PROCESS_VM_READ | 高 |
| 0x1010 | PROCESS_VM_READ + QUERY_INFO | 高 |

## 防护控制措施

| 控制措施 | 描述 | 有效性 |
|---------|-------------|---------------|
| Credential Guard | 虚拟化 LSASS 机密 | 高 -- 防止明文提取 |
| RunAsPPL | LSASS 受保护进程轻量级（Protected Process Light） | 中 -- 阻止未签名调用者 |
| ASR Rules | 针对 LSASS 的攻击面减少规则 | 中 -- 阻止常见工具 |
| LSASS SACL | LSASS 访问的审计日志 | 仅用于检测 |
| Windows Defender Credential Guard | 硬件支持的隔离 | 高 |

## 已知凭据转储工具

| 工具 | 方法 | 检测特征 |
|------|--------|-------------------|
| Mimikatz | 通过 API 直接读取 LSASS | sekurlsa::, lsadump:: |
| ProcDump | 通过 MiniDumpWriteDump 转储 LSASS | procdump -ma lsass |
| comsvcs.dll | 内置 DLL MiniDump 函数 | comsvcs.dll,MiniDump |
| Task Manager | 基于 GUI 的 LSASS 转储 | taskmgr.exe 访问 lsass |
| ntdsutil | 创建 IFM 用于 NTDS | "ac i ntds" "ifm" |
| secretsdump.py | 远程 NTDS 提取 | Impacket 网络活动 |
| LaZagne | 多源凭据收集 | lazagne.exe all |

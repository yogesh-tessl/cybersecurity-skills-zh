# 标准与参考 - 使用 EDR 检测凭据转储

## MITRE ATT&CK 映射

### T1003 - OS 凭据转储（父技术）

| 子技术 | 名称 | 描述 |
|---------------|------|-------------|
| T1003.001 | LSASS 内存 | 转储 LSASS 进程内存中存储的凭据 |
| T1003.002 | 安全账户管理器（SAM） | 从 SAM 数据库提取本地哈希 |
| T1003.003 | NTDS | 从域控制器窃取 AD 数据库 |
| T1003.004 | LSA 密钥 | 访问存储的服务账户凭据 |
| T1003.005 | 缓存域凭据 | 提取 DCC2 哈希凭据 |
| T1003.006 | DCSync | 模拟 DC 复制以提取凭据 |
| T1003.007 | Proc 文件系统（/proc） | Linux 凭据提取 |
| T1003.008 | /etc/passwd 和 /etc/shadow | Unix 凭据文件 |

### 相关技术
- **T1555 - 来自密码存储的凭据**：浏览器、密钥链、密码管理器凭据
- **T1552 - 不安全凭据**：文件、注册表、bash 历史、云元数据
- **T1558 - 窃取或伪造 Kerberos 票据**：Kerberoasting、黄金/白银票据
- **T1550 - 使用替代认证材料**：哈希传递、票据传递

### 战术
- **TA0006 - 凭据访问**

## 检测数据源

### LSASS 访问检测
| 来源 | Event ID | 详情 |
|--------|----------|---------|
| Sysmon | 10 | ProcessAccess - TargetImage = lsass.exe |
| Windows Security | 4656 | 请求进程对象句柄 |
| Windows Security | 4663 | 尝试访问进程对象 |
| Windows Security | 4688 | 带命令行的进程创建 |
| ETW | Microsoft-Windows-Kernel-Process | 内核级进程访问 |

### SAM/注册表检测
| 来源 | Event ID | 详情 |
|--------|----------|---------|
| Sysmon | 1 | 带保存 SAM/SECURITY/SYSTEM 的 reg.exe |
| Windows Security | 4656 | 注册表键句柄 |
| Windows Security | 4688 | reg.exe/regedit.exe 命令行 |

### DCSync 检测
| 来源 | Event ID | 详情 |
|--------|----------|---------|
| Windows Security | 4662 | DS-Replication-Get-Changes 操作 |
| Windows Security | 4624/4625 | 来自非 DC 来源对 DC 的认证 |
| 网络 | DRSUAPI | 用于目录复制的 RPC 调用 |

### NTDS 访问检测
| 来源 | Event ID | 详情 |
|--------|----------|---------|
| Sysmon | 1 | ntdsutil.exe、vssadmin.exe 执行 |
| Windows Security | 4688 | 卷影副本创建命令 |
| VSS | 8224 | 卷影副本服务（Volume Shadow Copy）操作 |

## LSASS 访问掩码参考

| 访问掩码 | 十六进制 | 含义 |
|-------------|-----|---------|
| PROCESS_VM_READ | 0x0010 | 读取进程内存 |
| PROCESS_QUERY_INFORMATION | 0x0400 | 查询进程信息 |
| 0x1010 | 组合 | VM_READ + QUERY_INFO（Mimikatz 默认） |
| 0x1038 | 组合 | 常见凭据转储掩码 |
| 0x1FFFFF | PROCESS_ALL_ACCESS | 进程完全访问 |
| 0x0410 | 组合 | Query + VM_READ 最小组合 |

## 已知凭据转储工具

| 工具 | 技术 | 检测特征 |
|------|-----------|-------------------|
| Mimikatz | T1003.001, T1003.006 | LSASS 访问掩码 0x1010，sekurlsa 模块 |
| LaZagne | T1003.001, T1555 | 多凭据提取器 |
| ProcDump | T1003.001 | 微软签名工具，-ma lsass.exe |
| comsvcs.dll | T1003.001 | 通过 rundll32 的 MiniDump |
| secretsdump.py | T1003.002, T1003.003, T1003.006 | Impacket DCSync/SAM |
| ntdsutil.exe | T1003.003 | IFM 创建 NTDS |
| SharpDump | T1003.001 | .NET LSASS 转储器 |
| PPLdump | T1003.001 | PPL 绕过 LSASS 转储 |
| nanodump | T1003.001 | 隐蔽 minidump |

## 法规参考
- NIST SP 800-171 Rev 2：3.1.1（访问控制）
- CIS Controls v8：Control 6（访问控制管理）
- PCI DSS 4.0：要求 7（限制访问）

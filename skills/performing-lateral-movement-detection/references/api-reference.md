# API 参考：横向移动检测

## Windows 事件日志 ID

| 事件 ID | 来源 | 说明 |
|---------|------|------|
| 4624 | 安全 | 成功登录（Logon_Type 3=网络，10=RDP） |
| 4625 | 安全 | 登录失败尝试 |
| 4648 | 安全 | 显式凭据登录（runas） |
| 4672 | 安全 | 分配特殊权限（管理员登录） |
| 4769 | 安全 | Kerberos TGS 请求（票据传递） |
| 5140 | 安全 | 网络共享访问（C$、ADMIN$、IPC$） |
| 7045 | 系统 | 安装了新服务（PsExec） |

## Sysmon 事件代码

| 事件代码 | 说明 |
|---------|------|
| 1 | 带命令行的进程创建 |
| 3 | 网络连接 |
| 10 | 进程访问（LSASS 凭据转储） |
| 17/18 | 命名管道创建/连接（PsExec） |

## MITRE ATT&CK 技术（TA0008）

| 技术 | ID | 检测信号 |
|------|----|---------|
| 哈希传递 | T1550.002 | NTLM Type 3 登录到多台主机 |
| PsExec | T1021.002 | PSEXESVC 服务创建 + 命名管道 |
| WMI 执行 | T1047 | WmiPrvSE 生成 cmd/powershell |
| RDP | T1021.001 | Logon_Type 10 到多个目标 |
| SMB 管理共享 | T1021.002 | C$/ADMIN$ 上的 EventCode 5140 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `csv` | 标准库 | 解析导出的 Windows 事件日志 |
| `json` | 标准库 | 报告输出生成 |
| `collections` | 标准库 | 事件聚合和计数 |

## 参考资料

- MITRE ATT&CK 横向移动：https://attack.mitre.org/tactics/TA0008/
- Splunk Security Essentials：https://splunkbase.splunk.com/app/3435
- Sigma 规则（横向移动）：https://github.com/SigmaHQ/sigma
- Microsoft Defender for Identity：https://learn.microsoft.com/en-us/defender-for-identity/

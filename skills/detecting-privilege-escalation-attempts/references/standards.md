# 标准与参考资料 - 检测权限提升尝试

## MITRE ATT&CK 映射

| 技术编号 | 名称 | 描述 |
|-----------|------|-------------|
| T1134 | Access Token Manipulation | 参见 attack.mitre.org/techniques/T1134 |
| T1548.002 | UAC Bypass | 参见 attack.mitre.org/techniques/T1548/002 |
| T1068 | Exploitation for Privilege Escalation | 参见 attack.mitre.org/techniques/T1068 |
| T1574.009 | Unquoted Service Path | 参见 attack.mitre.org/techniques/T1574/009 |

## 检测数据源

| 来源 | 事件 ID | 用途 |
|--------|----------|---------|
| Sysmon | 1 | 带命令行的进程创建 |
| Sysmon | 3 | 发起的网络连接 |
| Sysmon | 7 | 已加载的映像（DLL） |
| Sysmon | 10 | 进程访问（LSASS） |
| Sysmon | 11 | 文件创建 |
| Sysmon | 12/13 | 注册表创建/设置 |
| Sysmon | 22 | DNS 查询 |
| Sysmon | 25 | 进程篡改 |
| Windows Security | 4624 | 成功登录 |
| Windows Security | 4625 | 登录失败 |
| Windows Security | 4648 | 显式凭据登录 |
| Windows Security | 4672 | 分配特殊权限 |
| Windows Security | 4688 | 进程创建 |
| Windows Security | 4697 | 已安装服务 |
| Windows Security | 4698 | 已创建计划任务 |
| Windows Security | 4769 | 请求的 Kerberos TGS |
| Windows Security | 5140 | 已访问网络共享 |

## 参考资料

- MITRE ATT&CK Framework: https://attack.mitre.org/
- Sigma Detection Rules: https://github.com/SigmaHQ/sigma
- LOLBAS Project: https://lolbas-project.github.io/
- Atomic Red Team Tests: https://github.com/redcanaryco/atomic-red-team
- Red Canary 威胁检测报告
- SANS 威胁狩猎峰会资源

# 标准与参考 - Webshell 活动狩猎

## MITRE ATT&CK 映射

| 技术编号 | 名称 | 描述 |
|-----------|------|-------------|
| T1505.003 | Web Shell | 参见 attack.mitre.org/techniques/T1505/003 |
| T1190 | 利用面向公众的应用程序 | 参见 attack.mitre.org/techniques/T1190 |
| T1059.001 | PowerShell | 参见 attack.mitre.org/techniques/T1059/001 |

## 检测数据源

| 来源 | 事件 ID | 用途 |
|--------|----------|---------|
| Sysmon | 1 | 带命令行的进程创建 |
| Sysmon | 3 | 发起的网络连接 |
| Sysmon | 7 | 已加载镜像（DLL） |
| Sysmon | 10 | 进程访问（LSASS） |
| Sysmon | 11 | 文件创建 |
| Sysmon | 12/13 | 注册表创建/设置 |
| Sysmon | 22 | DNS 查询 |
| Sysmon | 25 | 进程篡改 |
| Windows Security | 4624 | 登录成功 |
| Windows Security | 4625 | 登录失败 |
| Windows Security | 4648 | 显式凭据登录 |
| Windows Security | 4672 | 分配特殊权限 |
| Windows Security | 4688 | 进程创建 |
| Windows Security | 4697 | 服务安装 |
| Windows Security | 4698 | 计划任务创建 |
| Windows Security | 4769 | Kerberos TGS 请求 |
| Windows Security | 5140 | 网络共享访问 |

## 参考资料

- MITRE ATT&CK 框架：https://attack.mitre.org/
- Sigma 检测规则：https://github.com/SigmaHQ/sigma
- LOLBAS 项目：https://lolbas-project.github.io/
- Atomic Red Team 测试：https://github.com/redcanaryco/atomic-red-team
- Red Canary 威胁检测报告
- SANS 威胁狩猎峰会资源

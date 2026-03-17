# 标准与参考 - 构建威胁狩猎假设框架

## MITRE ATT&CK 映射

| 技术 | 名称 | 描述 |
|-----------|------|-------------|
| TA0001 | 初始访问（Initial Access） | 参见 attack.mitre.org/techniques/TA0001 |
| TA0003 | 持久化（Persistence） | 参见 attack.mitre.org/techniques/TA0003 |
| TA0008 | 横向移动（Lateral Movement） | 参见 attack.mitre.org/techniques/TA0008 |
| TA0010 | 数据外泄（Exfiltration） | 参见 attack.mitre.org/techniques/TA0010 |

## 检测数据源

| 来源 | Event ID | 用途 |
|--------|----------|---------|
| Sysmon | 1 | 带命令行的进程创建 |
| Sysmon | 3 | 发起的网络连接 |
| Sysmon | 7 | 加载的镜像（DLL） |
| Sysmon | 10 | 进程访问（LSASS） |
| Sysmon | 11 | 文件创建 |
| Sysmon | 12/13 | 注册表创建/设置 |
| Sysmon | 22 | DNS 查询 |
| Sysmon | 25 | 进程篡改 |
| Windows Security | 4624 | 成功登录 |
| Windows Security | 4625 | 失败登录 |
| Windows Security | 4648 | 显式凭据登录 |
| Windows Security | 4672 | 分配特殊权限 |
| Windows Security | 4688 | 进程创建 |
| Windows Security | 4697 | 安装服务 |
| Windows Security | 4698 | 创建计划任务 |
| Windows Security | 4769 | Kerberos TGS 请求 |
| Windows Security | 5140 | 访问网络共享 |

## 参考资料

- MITRE ATT&CK Framework：https://attack.mitre.org/
- Sigma 检测规则：https://github.com/SigmaHQ/sigma
- LOLBAS 项目：https://lolbas-project.github.io/
- Atomic Red Team 测试：https://github.com/redcanaryco/atomic-red-team
- Red Canary 威胁检测报告
- SANS 威胁狩猎峰会资源

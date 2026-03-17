# 标准与参考资料 - 检测网络中的勒索软件前兆

## MITRE ATT&CK 映射

### 初始访问（Initial Access，TA0001）
- T1078：有效账户（来自 IAB 的泄露凭据）
- T1133：外部远程服务（VPN/RDP 利用）
- T1566：钓鱼（邮件初始访问）

### 命令与控制（Command and Control，TA0011）
- T1071.001：应用层协议：Web（HTTPS 信标）
- T1071.004：应用层协议：DNS（DNS 隧道）
- T1573：加密信道（TLS 上的 C2）
- T1090：代理（重定向器与中继基础设施）

### 凭据访问（Credential Access，TA0006）
- T1558.003：Kerberoasting
- T1003.006：DCSync
- T1557：对手中间人攻击（NTLM 中继）

### 发现（Discovery，TA0007）
- T1046：网络服务发现（端口扫描）
- T1018：远程系统发现（AD 枚举）
- T1087：账户发现

### 横向移动（Lateral Movement，TA0008）
- T1021.002：远程服务：SMB/Windows Admin Shares
- T1021.001：远程服务：RDP
- T1047：Windows 管理规范（WMI）
- T1569.002：系统服务：服务执行（PsExec）

## 行业参考资料

### CISA 公告
- AA23-136A：#StopRansomware - BianLian 勒索软件组织
- AA23-158A：#StopRansomware - CL0P 勒索软件团伙
- AA24-131A：#StopRansomware - Black Basta
- AA23-165A：了解勒索软件威胁行为者：LockBit

### NIST
- SP 800-94 Rev 1：入侵检测与预防系统指南
- SP 800-86：将取证技术集成到事件响应中的指南
- IR 8374：勒索软件风险管理

### 威胁情报来源
- abuse.ch Feodo Tracker: https://feodotracker.abuse.ch/
- abuse.ch ThreatFox: https://threatfox.abuse.ch/
- CISA 已知被利用漏洞: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Emerging Threats Ruleset: https://rules.emergingthreats.net/

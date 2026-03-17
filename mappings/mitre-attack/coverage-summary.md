# ATT&CK 覆盖摘要

将 607 个网络安全技能映射到 MITRE ATT&CK Enterprise v15 战术的覆盖分析。

## 战术覆盖矩阵

| ATT&CK 战术 | ID | 相关子领域 | 技能数 |
|-------------|-----|-----------|--------|
| 侦察（Reconnaissance） | TA0043 | threat-intelligence, penetration-testing, red-teaming | ~48 |
| 资源开发（Resource Development） | TA0042 | threat-intelligence, red-teaming | ~30 |
| 初始访问（Initial Access） | TA0001 | web-application-security, phishing-defense, api-security | ~45 |
| 执行（Execution） | TA0002 | malware-analysis, endpoint-security, soc-operations | ~32 |
| 持久化（Persistence） | TA0003 | threat-hunting, digital-forensics, endpoint-security | ~28 |
| 权限提升（Privilege Escalation） | TA0004 | penetration-testing, red-teaming, identity-access-management | ~40 |
| 防御规避（Defense Evasion） | TA0005 | malware-analysis, endpoint-security, threat-hunting | ~25 |
| 凭据访问（Credential Access） | TA0006 | identity-access-management, penetration-testing | ~30 |
| 发现（Discovery） | TA0007 | penetration-testing, threat-hunting, network-security | ~35 |
| 横向移动（Lateral Movement） | TA0008 | red-teaming, network-security, soc-operations | ~28 |
| 收集（Collection） | TA0009 | digital-forensics, threat-hunting | ~22 |
| 命令与控制（Command and Control） | TA0011 | threat-intelligence, network-security, soc-operations | ~30 |
| 数据外泄（Exfiltration） | TA0010 | threat-hunting, digital-forensics, network-security | ~20 |
| 影响（Impact） | TA0040 | ransomware-defense, incident-response, ot-ics-security | ~35 |

## 子领域-战术热力图

展示各子领域对每个 ATT&CK 战术的技能贡献。强度表示相关性（H = 高、M = 中、L = 低）。

| 子领域（技能数） | 侦察 | 资源开发 | 初始访问 | 执行 | 持久化 | 权限提升 | 防御规避 | 凭据访问 | 发现 | 横向移动 | 收集 | C2 | 外泄 | 影响 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| web-application-security (41) | L | - | **H** | M | L | M | L | M | L | - | - | - | - | M |
| threat-intelligence (43) | **H** | **H** | M | L | L | - | L | - | M | - | - | **H** | L | L |
| threat-hunting (35) | L | - | M | M | **H** | M | **H** | M | **H** | M | **H** | M | **H** | M |
| digital-forensics (34) | - | - | L | M | **H** | L | M | L | L | M | **H** | L | M | M |
| malware-analysis (34) | - | L | M | **H** | **H** | M | **H** | L | L | L | M | **H** | L | M |
| identity-access-management (33) | - | - | M | L | M | **H** | L | **H** | L | M | - | - | - | - |
| network-security (33) | M | - | M | L | L | L | L | L | M | **H** | L | **H** | **H** | L |
| soc-operations (33) | L | - | M | **H** | M | M | M | M | M | M | M | M | M | M |
| cloud-security (48) | M | M | **H** | M | M | **H** | M | **H** | **H** | M | M | L | M | M |
| api-security (28) | L | - | **H** | M | L | M | L | **H** | L | - | M | - | M | L |
| ot-ics-security (28) | M | L | M | M | M | L | L | M | **H** | M | **H** | M | L | **H** |
| container-security (26) | L | L | M | **H** | M | **H** | **H** | M | M | L | L | L | M | M |
| incident-response (24) | - | - | M | M | M | M | M | M | L | M | M | M | M | **H** |
| vulnerability-management (24) | M | - | **H** | M | L | M | L | L | **H** | L | - | - | - | M |
| penetration-testing (23) | **H** | M | **H** | **H** | M | **H** | M | **H** | **H** | M | M | M | M | L |
| red-teaming (24) | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** | **H** |
| devsecops (16) | L | L | M | M | L | M | L | M | L | - | - | - | - | L |
| endpoint-security (16) | - | - | M | **H** | **H** | **H** | **H** | M | M | M | M | M | L | M |
| phishing-defense (16) | M | M | **H** | M | - | - | M | **H** | - | - | M | L | L | L |
| cryptography (13) | - | - | L | - | - | - | M | **H** | - | - | M | M | **H** | L |
| zero-trust-architecture (13) | - | - | M | L | L | **H** | L | **H** | L | **H** | L | L | M | - |
| mobile-security (12) | M | L | **H** | M | M | M | M | M | M | L | M | M | M | L |
| compliance-governance (5) | L | L | L | - | - | L | - | L | L | - | - | - | - | L |
| ransomware-defense (5) | - | - | M | M | M | L | M | - | - | - | M | M | L | **H** |

## 关键技术覆盖

基于技能内容分析的高置信度技术-技能映射。

### 初始访问（TA0001） -- 45 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 钓鱼（Phishing） | T1566 | analyzing-phishing-email-headers, analyzing-certificate-transparency-for-phishing, 14 个 phishing-defense 技能 |
| 利用面向公众的应用（Exploit Public-Facing Application） | T1190 | 41 个 web-application-security 技能, 28 个 api-security 技能 |
| 外部远程服务（External Remote Services） | T1133 | network-security VPN/远程访问技能 |
| 有效账户（Valid Accounts） | T1078 | identity-access-management 凭据技能 |
| 供应链入侵（Supply Chain Compromise） | T1195 | analyzing-supply-chain-malware-artifacts, devsecops 依赖扫描 |

### 执行（TA0002） -- 32 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 命令和脚本解释器（Command and Scripting Interpreter） | T1059 | malware-analysis 脚本分析技能 |
| 利用客户端执行（Exploitation for Client Execution） | T1203 | web-application-security 利用技能 |
| 用户执行（User Execution） | T1204 | phishing-defense 安全意识技能 |
| 容器管理命令（Container Administration Command） | T1609 | container-security 技能 |

### 持久化（TA0003） -- 28 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 启动或登录自动启动执行（Boot or Logon Autostart Execution） | T1547 | analyzing-malware-persistence-with-autoruns, analyzing-windows-registry-for-artifacts |
| 计划任务/作业（Scheduled Task/Job） | T1053 | endpoint-security 计划任务技能 |
| 创建账户（Create Account） | T1136 | identity-access-management 监控技能 |
| 植入内部镜像（Implant Internal Image） | T1525 | container-security 镜像扫描技能 |

### 权限提升（TA0004） -- 40 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 利用漏洞提权（Exploitation for Privilege Escalation） | T1068 | penetration-testing 权限提升技能 |
| 访问令牌操纵（Access Token Manipulation） | T1134 | identity-access-management 令牌技能 |
| 容器逃逸（Container Escape） | T1611 | container-security 逃逸检测技能 |
| 域策略修改（Domain Policy Modification） | T1484 | identity-access-management AD 技能 |

### 防御规避（TA0005） -- 25 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 混淆文件或信息（Obfuscated Files or Information） | T1027 | analyzing-packed-malware-with-upx-unpacker, 恶意软件去混淆技能 |
| 伪装（Masquerading） | T1036 | threat-hunting 检测技能 |
| Rootkit | T1014 | analyzing-bootkit-and-rootkit-samples |
| 指标移除（Indicator Removal） | T1070 | digital-forensics 反取证技能 |

### 凭据访问（TA0006） -- 30 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 操作系统凭据转储（OS Credential Dumping） | T1003 | analyzing-memory-dumps-with-volatility, penetration-testing 凭据技能 |
| 暴力破解（Brute Force） | T1110 | identity-access-management 认证技能 |
| 窃取 Web 会话 Cookie（Steal Web Session Cookie） | T1539 | web-application-security 会话技能 |
| 不安全的凭据存储（Unsecured Credentials） | T1552 | cloud-security 密钥管理技能 |

### 发现（TA0007） -- 35 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 网络服务发现（Network Service Discovery） | T1046 | network-security 扫描技能, penetration-testing 侦察 |
| 系统信息发现（System Information Discovery） | T1082 | threat-hunting 系统枚举技能 |
| 云基础设施发现（Cloud Infrastructure Discovery） | T1580 | cloud-security 资产发现技能 |
| 账户发现（Account Discovery） | T1087 | identity-access-management 枚举技能 |

### 横向移动（TA0008） -- 28 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 远程服务（Remote Services） | T1021 | network-security 远程访问技能 |
| 横向工具传输（Lateral Tool Transfer） | T1570 | threat-hunting 横向移动检测技能 |
| 使用替代认证材料（Use Alternate Authentication Material） | T1550 | identity-access-management 哈希传递技能 |
| 利用远程服务（Exploitation of Remote Services） | T1210 | penetration-testing 利用技能 |

### 收集（TA0009） -- 22 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 本地系统数据（Data from Local System） | T1005 | digital-forensics 磁盘/文件分析技能 |
| 网络共享驱动器数据（Data from Network Shared Drive） | T1039 | threat-hunting 数据访问监控技能 |
| 邮件收集（Email Collection） | T1114 | analyzing-outlook-pst-for-email-forensics |
| 屏幕截图（Screen Capture） | T1113 | malware-analysis 行为分析技能 |

### 命令与控制（TA0011） -- 30 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 应用层协议（Application Layer Protocol） | T1071 | analyzing-command-and-control-communication, network-security C2 检测 |
| 加密通道（Encrypted Channel） | T1573 | analyzing-network-covert-channels-in-malware |
| 入站工具传输（Ingress Tool Transfer） | T1105 | analyzing-cobalt-strike-beacon-configuration |
| 代理（Proxy） | T1090 | network-security 代理分析技能 |

### 数据外泄（TA0010） -- 20 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 通过 C2 通道外泄（Exfiltration Over C2 Channel） | T1041 | analyzing-dns-logs-for-exfiltration |
| 通过替代协议外泄（Exfiltration Over Alternative Protocol） | T1048 | network-security 协议分析技能 |
| 通过 Web 服务外泄（Exfiltration Over Web Service） | T1567 | cloud-security 数据防泄漏技能 |

### 影响（TA0040） -- 35 个技能

| 技术 | ID | 主要技能 |
|------|-----|----------|
| 加密数据以造成影响（Data Encrypted for Impact） | T1486 | analyzing-ransomware-encryption-mechanisms, 5 个 ransomware-defense 技能 |
| 服务停止（Service Stop） | T1489 | incident-response 服务恢复技能 |
| 抑制系统恢复（Inhibit System Recovery） | T1490 | ransomware-defense 恢复技能 |
| 操纵控制（Manipulation of Control） | T0831 | ot-ics-security 控制系统技能 |

## 覆盖差距

补充以下技能可提升 ATT&CK 覆盖：

| 差距领域 | ATT&CK 技术 | 建议 |
|----------|-------------|------|
| 固件攻击 | T1542（Pre-OS Boot） | 添加 UEFI/固件分析技能 |
| 音视频捕获 | T1123, T1125 | 添加监控检测技能 |
| 云特定横向移动 | T1550.001（云中 Web 会话 Cookie） | 扩展 cloud-security 横向移动 |
| 硬件添加 | T1200 | 添加物理安全评估技能 |
| 流量信号 | T1205 | 添加网络隐蔽通道检测技能 |

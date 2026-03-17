# MITRE ATT&CK 映射

本目录将仓库中的网络安全技能映射到 [MITRE ATT&CK](https://attack.mitre.org/) 框架（Enterprise v15）。

## 概述

MITRE ATT&CK 是一个经过精心整理的知识库和网络对手行为模型，反映了对手生命周期的各个阶段及其目标平台。此映射将我们的实操技能连接到 ATT&CK 战术和技术，实现以下目标：

- **基于威胁的防御** -- 根据真实对手行为优先发展技能
- **差距分析** -- 识别现有技能尚未覆盖的 ATT&CK 技术
- **紫队演练** -- 为每项技术配对进攻（红队）和防御（蓝队）技能
- **Agent 驱动的发现** -- AI Agent 可通过 ATT&CK ID 查询技能，用于自动化安全工作流

## 映射方法论

### 战术映射（TA00xx）

14 个 ATT&CK Enterprise 战术中的每一个都代表一个独特的对手目标。技能根据其帮助实现（进攻）或防御（防御）的对手目标映射到战术：

| 战术 | ID | 进攻技能 | 防御技能 |
|------|-----|----------|----------|
| 侦察（Reconnaissance） | TA0043 | penetration-testing, red-teaming | threat-intelligence, phishing-defense |
| 资源开发（Resource Development） | TA0042 | red-teaming | threat-intelligence |
| 初始访问（Initial Access） | TA0001 | web-application-security, penetration-testing | phishing-defense, endpoint-security |
| 执行（Execution） | TA0002 | penetration-testing, red-teaming | malware-analysis, endpoint-security, soc-operations |
| 持久化（Persistence） | TA0003 | red-teaming, penetration-testing | threat-hunting, digital-forensics, endpoint-security |
| 权限提升（Privilege Escalation） | TA0004 | penetration-testing, red-teaming | endpoint-security, identity-access-management |
| 防御规避（Defense Evasion） | TA0005 | red-teaming | malware-analysis, endpoint-security, threat-hunting |
| 凭据访问（Credential Access） | TA0006 | penetration-testing, red-teaming | identity-access-management, soc-operations |
| 发现（Discovery） | TA0007 | penetration-testing, red-teaming | threat-hunting, network-security |
| 横向移动（Lateral Movement） | TA0008 | red-teaming, penetration-testing | network-security, threat-hunting, soc-operations |
| 收集（Collection） | TA0009 | red-teaming | digital-forensics, threat-hunting |
| 命令与控制（Command and Control） | TA0011 | red-teaming | threat-intelligence, network-security, soc-operations |
| 数据外泄（Exfiltration） | TA0010 | red-teaming | threat-hunting, digital-forensics, network-security |
| 影响（Impact） | TA0040 | red-teaming | ransomware-defense, incident-response |

### 技术映射（T1xxx）

技能根据其内容映射到具体技术。示例：

| 技术 | ID | 示例技能 |
|------|-----|----------|
| 钓鱼（Phishing） | T1566 | analyzing-phishing-email-headers, analyzing-certificate-transparency-for-phishing |
| 利用面向公众的应用（Exploit Public-Facing Application） | T1190 | web-application-security 技能（SQL 注入、XSS、SSRF） |
| 操作系统凭据转储（OS Credential Dumping） | T1003 | penetration-testing 凭据采集技能 |
| PowerShell | T1059.001 | analyzing-windows-event-logs-in-splunk, malware-analysis 技能 |
| 远程服务（Remote Services） | T1021 | network-security 横向移动技能 |
| 加密数据以造成影响（Data Encrypted for Impact） | T1486 | analyzing-ransomware-encryption-mechanisms |
| 命令和脚本解释器（Command and Scripting Interpreter） | T1059 | malware-analysis 脚本去混淆技能 |
| 计划任务/作业（Scheduled Task/Job） | T1053 | analyzing-malware-persistence-with-autoruns |
| 注册表启动项（Registry Run Keys） | T1547.001 | analyzing-windows-registry-for-artifacts |
| DLL 侧加载（DLL Side-Loading） | T1574.002 | analyzing-bootkit-and-rootkit-samples |

### 子技术映射（T1xxx.xxx）

在适用的情况下，技能会被映射到子技术以提高精度。例如：

- `T1566.001`（鱼叉式钓鱼附件） -- analyzing-email-headers-for-phishing-investigation
- `T1566.002`（鱼叉式钓鱼链接） -- analyzing-certificate-transparency-for-phishing
- `T1003.001`（LSASS 内存） -- analyzing-memory-dumps-with-volatility

## ATT&CK Navigator 集成

您可以使用 [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) 可视化我们的技能覆盖范围。要生成 Navigator 图层：

1. 使用 [`coverage-summary.md`](coverage-summary.md) 中的覆盖摘要识别已覆盖的战术
2. 将战术/技术 ID 导入 Navigator 图层 JSON
3. 按覆盖深度（每项技术的技能数）进行颜色编码

### 建议的颜色标度

| 覆盖度 | 颜色 | 含义 |
|--------|------|------|
| 0 个技能 | 白色 | 无覆盖 -- 差距 |
| 1-2 个技能 | 浅蓝色 | 基本覆盖 |
| 3-5 个技能 | 中蓝色 | 中等覆盖 |
| 6+ 个技能 | 深蓝色 | 强覆盖 |

## 技能标签约定

与 ATT&CK 相关的技能在其 YAML frontmatter 中携带以下标签：

- `mitre-attack` -- 与 ATT&CK 的一般相关性（目前有 56 个技能标记）
- 特定技术的标签，如 `privilege-escalation`、`lateral-movement`、`persistence`
- 映射到 ATT&CK 软件条目的工具特定标签（如 `cobalt-strike`、`mimikatz`）

## 如何贡献映射

1. **识别技能** -- 阅读技能的 SKILL.md 了解其内容
2. **查找 ATT&CK 技术** -- 在 [attack.mitre.org](https://attack.mitre.org/) 搜索匹配的技术
3. **确定进攻与防御** -- 该技能是关于执行还是检测/预防该技术？
4. **更新映射** -- 将技术 ID 添加到本目录的相应表格中
5. **更新技能标签** -- 将 `mitre-attack` 和特定技术标签添加到技能的 frontmatter 中
6. **提交 PR** -- 包含 ATT&CK 技术 URL 作为依据

## 参考资料

- [MITRE ATT&CK Enterprise 矩阵](https://attack.mitre.org/matrices/enterprise/)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK v15 发布说明](https://attack.mitre.org/resources/updates/)
- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) -- 与 ot-ics-security 技能相关
- [MITRE ATT&CK for Mobile](https://attack.mitre.org/matrices/mobile/) -- 与 mobile-security 技能相关

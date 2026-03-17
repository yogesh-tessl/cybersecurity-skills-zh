# NIST CSF 2.0 对齐表

每个技能子领域与 NIST CSF 2.0 功能和类别的完整映射。

## 子领域-CSF 对齐

| 子领域 | 技能数 | GV | ID | PR | PR | DE | RS | RC |
|--------|--------|-----|-----|-----|-----|-----|-----|-----|
| | | 治理 | 识别 | 保护 | 保护 | 检测 | 响应 | 恢复 |

### 详细对齐

| 子领域（技能数） | 主要 CSF 功能 | CSF 类别 | 对齐理由 |
|-----------------|--------------|----------|----------|
| api-security (28) | 保护（PR） | PR.DS, PR.PS | API 加固、认证、输入验证 |
| cloud-security (48) | 识别（ID）、保护（PR） | ID.AM, PR.DS, PR.PS, PR.IR | 云资产管理、数据保护、基础设施韧性 |
| compliance-governance (5) | 治理（GV） | GV.OC, GV.RM, GV.RR, GV.PO, GV.OV | 风险策略、政策、组织监督 |
| container-security (26) | 保护（PR） | PR.PS, GV.SC | 平台安全、供应链风险管理 |
| cryptography (13) | 保护（PR） | PR.DS | 静态和传输中的数据机密性和完整性 |
| devsecops (16) | 保护（PR）、治理（GV） | PR.PS, GV.SC | 安全开发生命周期、供应链安全 |
| digital-forensics (34) | 响应（RS） | RS.AN, RS.MA | 事件分析、证据收集和检查 |
| endpoint-security (16) | 保护（PR）、检测（DE） | PR.PS, DE.CM, DE.AE | 终端加固、持续监控、威胁检测 |
| identity-access-management (33) | 保护（PR）、治理（GV） | PR.AA, GV.RR | 身份生命周期、认证、授权、访问治理 |
| incident-response (24) | 响应（RS）、恢复（RC） | RS.MA, RS.AN, RS.MI, RS.CO, RC.RP, RC.CO | 从检测到恢复的完整事件生命周期 |
| malware-analysis (34) | 检测（DE）、响应（RS） | DE.AE, RS.AN | 不利事件分析、逆向工程、威胁特征化 |
| mobile-security (12) | 保护（PR） | PR.PS, PR.DS | 移动平台安全、应用数据保护 |
| network-security (33) | 保护（PR）、检测（DE） | PR.IR, DE.CM | 网络基础设施韧性、流量监控 |
| ot-ics-security (28) | 保护（PR）、检测（DE） | PR.PS, PR.IR, DE.CM | 工业控制系统保护和监控 |
| penetration-testing (23) | 识别（ID） | ID.RA | 通过进攻性安全测试进行风险评估 |
| phishing-defense (16) | 保护（PR）、检测（DE） | PR.AT, DE.CM, DE.AE | 安全意识培训、钓鱼检测 |
| ransomware-defense (5) | 响应（RS）、恢复（RC） | RS.MI, RC.RP | 勒索软件缓解和恢复规划 |
| red-teaming (24) | 识别（ID） | ID.RA, ID.IM | 用于风险评估和项目改进的对手模拟 |
| soc-operations (33) | 检测（DE）、响应（RS） | DE.CM, DE.AE, RS.MA | 持续监控、告警分诊、事件管理 |
| threat-hunting (35) | 检测（DE） | DE.CM, DE.AE | 主动威胁检测、假设驱动分析 |
| threat-intelligence (43) | 识别（ID）、检测（DE） | ID.RA, DE.AE | 威胁态势理解、情报驱动检测 |
| vulnerability-management (24) | 识别（ID） | ID.RA, GV.RM | 漏洞识别、风险评估、修复优先级排序 |
| web-application-security (41) | 保护（PR）、识别（ID） | PR.DS, PR.PS, ID.RA | 应用安全测试和加固 |
| zero-trust-architecture (13) | 保护（PR） | PR.AA, PR.IR | 零信任访问控制和网络分段 |

## CSF 类别覆盖摘要

### 治理（GV）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 组织背景 | GV.OC | 理解组织使命和利益相关者期望 | compliance-governance |
| 风险管理策略 | GV.RM | 风险管理优先级、约束和风险偏好 | compliance-governance, vulnerability-management |
| 角色、职责和授权 | GV.RR | 建立网络安全角色和授权 | compliance-governance, identity-access-management |
| 政策 | GV.PO | 建立组织网络安全政策 | compliance-governance, zero-trust-architecture |
| 监督 | GV.OV | 审查网络安全活动的结果 | compliance-governance, soc-operations |
| 网络安全供应链风险管理 | GV.SC | 管理供应链风险 | devsecops, container-security |

### 识别（ID）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 资产管理 | ID.AM | 识别和管理支撑组织的资产 | cloud-security, container-security, network-security |
| 风险评估 | ID.RA | 理解组织的网络安全风险 | vulnerability-management, threat-intelligence, penetration-testing, red-teaming |
| 改进 | ID.IM | 识别组织网络安全改进点 | soc-operations, red-teaming, compliance-governance |

### 保护（PR）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 身份管理、认证和访问控制 | PR.AA | 限制授权用户、服务和硬件的访问 | identity-access-management, zero-trust-architecture |
| 意识和培训 | PR.AT | 为人员提供网络安全意识和培训 | phishing-defense, compliance-governance |
| 数据安全 | PR.DS | 按照组织的风险策略管理数据 | cryptography, cloud-security, api-security |
| 平台安全 | PR.PS | 按照风险策略管理硬件、软件和服务 | endpoint-security, container-security, devsecops, ot-ics-security |
| 技术基础设施韧性 | PR.IR | 管理安全架构以保护资产的机密性、完整性和可用性 | network-security, zero-trust-architecture, ot-ics-security |

### 检测（DE）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 持续监控 | DE.CM | 监控资产以发现异常和失陷指标 | soc-operations, threat-hunting, network-security, endpoint-security |
| 不利事件分析 | DE.AE | 分析异常和潜在的不利事件 | threat-hunting, malware-analysis, soc-operations, threat-intelligence |

### 响应（RS）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 事件管理 | RS.MA | 管理对检测到事件的响应 | incident-response, soc-operations |
| 事件分析 | RS.AN | 进行调查以理解事件 | digital-forensics, malware-analysis, threat-intelligence |
| 事件响应报告和沟通 | RS.CO | 与内部和外部利益相关者协调响应活动 | incident-response, compliance-governance |
| 事件缓解 | RS.MI | 执行活动以防止事件扩大和缓解影响 | incident-response, endpoint-security, network-security |

### 恢复（RC）

| 类别 | ID | 描述 | 子领域覆盖 |
|------|-----|------|-----------|
| 事件恢复计划执行 | RC.RP | 执行恢复活动以确保运营可用性 | incident-response, ransomware-defense |
| 事件恢复沟通 | RC.CO | 与内部和外部各方协调恢复活动 | incident-response, compliance-governance |

## 差距分析

| CSF 类别 | 当前覆盖 | 差距 |
|----------|---------|------|
| GV.OC | 低（5 个技能） | 需要更多组织安全背景和使命对齐技能 |
| GV.PO | 低 | 需要专门的政策制定和管理技能 |
| PR.AT | 中等（16 个技能） | 可扩展钓鱼以外的安全意识培训 |
| RC.RP | 低（29 个技能） | 需要更多灾难恢复和业务连续性技能 |
| RC.CO | 低 | 需要专门的事件沟通和利益相关者管理技能 |

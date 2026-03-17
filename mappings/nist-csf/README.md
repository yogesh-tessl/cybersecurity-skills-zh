# NIST 网络安全框架 2.0 映射

本目录将仓库中的网络安全技能映射到 [NIST 网络安全框架（CSF）2.0](https://www.nist.gov/cyberframework)（2024 年 2 月发布）。

## 概述

NIST CSF 2.0 将网络安全活动组织为 6 个核心功能，代表管理网络安全风险的完整生命周期。此映射使组织能够：

- **对齐技能发展** -- 与其 CSF 实施层级对齐
- **识别培训差距** -- 跨 CSF 功能识别
- **构建基于角色的学习路径** -- 使用 CSF 类别
- **自动化合规映射** -- 通过 AI Agent 查询

## CSF 2.0 功能与技能对齐

### 治理（Govern, GV） -- 网络安全风险管理策略

建立和监控组织的网络安全风险管理策略、期望和政策。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 组织背景 | GV.OC | compliance-governance | 5 |
| 风险管理策略 | GV.RM | compliance-governance, vulnerability-management | 29 |
| 角色、职责和授权 | GV.RR | compliance-governance, identity-access-management | 38 |
| 政策 | GV.PO | compliance-governance, zero-trust-architecture | 18 |
| 监督 | GV.OV | compliance-governance, soc-operations | 38 |
| 网络安全供应链风险管理 | GV.SC | devsecops, container-security | 42 |

**主要子领域**：compliance-governance (5), identity-access-management (33), devsecops (16)

### 识别（Identify, ID） -- 理解组织网络安全风险

理解组织当前的网络安全风险。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 资产管理 | ID.AM | cloud-security, container-security, network-security | 107 |
| 风险评估 | ID.RA | vulnerability-management, threat-intelligence | 67 |
| 改进 | ID.IM | soc-operations, compliance-governance | 38 |

**主要子领域**：vulnerability-management (24), threat-intelligence (43), cloud-security (48)

### 保护（Protect, PR） -- 保障资产安全

使用安全措施预防或降低网络安全风险。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 身份管理、认证和访问控制 | PR.AA | identity-access-management, zero-trust-architecture | 46 |
| 意识和培训 | PR.AT | phishing-defense, compliance-governance | 21 |
| 数据安全 | PR.DS | cryptography, cloud-security, api-security | 89 |
| 平台安全 | PR.PS | endpoint-security, container-security, devsecops, ot-ics-security | 58 |
| 技术基础设施韧性 | PR.IR | network-security, zero-trust-architecture | 46 |

**主要子领域**：zero-trust-architecture (13), devsecops (16), identity-access-management (33), cryptography (13)

### 检测（Detect, DE） -- 发现和分析网络安全事件

发现和分析可能的网络安全入侵和异常。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 持续监控 | DE.CM | soc-operations, threat-hunting, network-security | 101 |
| 不利事件分析 | DE.AE | threat-hunting, malware-analysis, soc-operations | 102 |

**主要子领域**：threat-hunting (35), soc-operations (33), malware-analysis (34)

### 响应（Respond, RS） -- 对检测到的事件采取行动

管理和响应检测到的网络安全事件。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 事件管理 | RS.MA | incident-response, soc-operations | 57 |
| 事件分析 | RS.AN | digital-forensics, malware-analysis, threat-intelligence | 111 |
| 事件响应报告和沟通 | RS.CO | incident-response, compliance-governance | 29 |
| 事件缓解 | RS.MI | incident-response, endpoint-security, network-security | 73 |

**主要子领域**：incident-response (24), digital-forensics (34), malware-analysis (34)

### 恢复（Recover, RC） -- 事件后恢复能力

恢复受网络安全事件影响的资产和运营。

| 类别 | ID | 映射的子领域 | 技能数 |
|------|-----|-------------|--------|
| 事件恢复计划执行 | RC.RP | incident-response, ransomware-defense | 29 |
| 事件恢复沟通 | RC.CO | incident-response, compliance-governance | 29 |

**主要子领域**：incident-response (24), ransomware-defense (5)

## 功能覆盖分布

```
治理   (GV): ████████████░░░░░░░░  ~54 个技能（合规、IAM、DevSecOps）
识别   (ID): ██████████████████░░  ~115 个技能（漏洞管理、威胁情报、云安全）
保护   (PR): ████████████████████  ~160 个技能（IAM、零信任、DevSecOps、密码学）
检测   (DE): ████████████████░░░░  ~102 个技能（威胁狩猎、SOC、恶意软件分析）
响应   (RS): ██████████████████░░  ~111 个技能（事件响应、取证、恶意软件分析）
恢复   (RC): ████░░░░░░░░░░░░░░░░  ~29 个技能（事件恢复、勒索软件防御）
```

## 使用指南

### 适用于组织

1. 确定您的目标 CSF 实施层级（部分、风险知悉、可重复、自适应）
2. 识别您的 CSF 功能优先级
3. 使用上述类别表找到相关的技能子领域
4. 将这些子领域的技能部署到团队的培训计划中

### 适用于 AI Agent

使用子领域过滤器按 CSF 功能查询技能：

```
# 查找所有检测（DE）功能技能
Filter: subdomain IN (threat-hunting, soc-operations, malware-analysis)

# 查找所有保护（PR）功能技能
Filter: subdomain IN (identity-access-management, zero-trust-architecture, devsecops, cryptography)
```

### 适用于安全团队

使用 [`csf-alignment.md`](csf-alignment.md) 中的对齐表获取完整的子领域-类别交叉引用。

## 参考资料

- [NIST CSF 2.0（2024 年 2 月）](https://www.nist.gov/cyberframework)
- [NIST SP 800-53 Rev. 5 控制映射](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
- [CSF 2.0 快速入门指南](https://www.nist.gov/cyberframework/getting-started)
- [CSF 2.0 参考工具](https://csrc.nist.gov/Projects/Cybersecurity-Framework/Filters)

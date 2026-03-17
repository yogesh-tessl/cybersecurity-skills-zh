# 标准与参考 - XM Cyber 攻击路径分析

## XM Cyber 资源
- XM Cyber 平台：https://xmcyber.com/
- 2024 年暴露管理状态报告：https://info.xmcyber.com/2024-state-of-exposure-management
- CTEM（持续威胁暴露管理）：https://xmcyber.com/ctem/
- XM Cyber EASM 集成：https://xmcyber.com/press-release/xm-cyber-unifies-external-discovery-with-internal-validation/

## 行业框架
- **Gartner CTEM**：持续威胁暴露管理框架（2022 年）
- **MITRE ATT&CK**：横向移动和权限提升技术
- **NIST CSF 2.0**：识别、保护、检测功能
- **CIS Controls v8.1 控制 7**：持续漏洞管理

## 研究发现（2024 年）
| 指标 | 发现 |
|--------|---------|
| 每个组织平均暴露数 | ~15,000 |
| 基于 CVE 的暴露 | 总量的 < 1% |
| 错误配置暴露 | ~80% |
| 身份/凭据暴露 | ~40% |
| 关键阻塞点 | 所有暴露的 2% |
| 本地到云端的横向移动 | 70% 的组织 |
| 两跳内被攻陷的云资产 | 93% |

## 相关技术
- BloodHound/SharpHound：Active Directory 攻击路径分析
- PurpleKnight：AD 安全评估
- CrowdStrike Falcon Exposure Management
- Tenable Identity Exposure
- Microsoft Defender for Identity

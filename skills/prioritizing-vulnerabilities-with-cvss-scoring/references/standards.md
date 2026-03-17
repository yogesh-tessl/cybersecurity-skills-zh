# 标准与参考 — 使用 CVSS 评分进行漏洞优先级排序（CVSS Scoring）

## CVSS 官方文档
- CVSS v4.0 规范：https://www.first.org/cvss/specification-document
- CVSS v4.0 用户指南：https://www.first.org/cvss/v4.0/user-guide
- CVSS v4.0 计算器：https://www.first.org/cvss/calculator/4.0
- NVD CVSS v4 计算器：https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator
- Red Hat CVSS v4 计算器：https://github.com/RedHatProductSecurity/cvss-v4-calculator

## 互补评分系统
- EPSS（漏洞利用预测，Exploit Prediction）：https://www.first.org/epss/
- SSVC（利益相关者专项漏洞分类，Stakeholder-Specific Vulnerability Categorization）：https://www.cisa.gov/ssvc
- CISA KEV 目录（已知被利用漏洞目录）：https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## 行业标准
- **NIST SP 800-40 Rev 4**：企业补丁管理规划指南
- **NIST NVD**：国家漏洞数据库对所有 CVE 使用 CVSS 评分
- **PCI DSS v4.0**：要求对漏洞优先级排序使用 CVSS 评分
- **ISO 27001:2022 A.8.8**：技术漏洞管理

## CVSS v4.0 与 v3.1 主要差异
| 特性 | CVSS v3.1 | CVSS v4.0 |
|---------|-----------|-----------|
| 指标组 | 3 个（基础、时效、环境） | 4 个（基础、威胁、环境、补充） |
| 攻击需求（Attack Requirements） | 无 | 新增指标（AT） |
| 用户交互（User Interaction） | 无/必需 | 无/被动/主动 |
| 影响范围（Scope） | 变化/不变 | 替换为后续系统指标 |
| 时效→威胁 | 报告置信度、修复级别、漏洞利用成熟度 | 仅漏洞利用成熟度 |
| 补充指标 | 无 | 安全性、可自动化性、恢复能力等 |

## 严重性阈值
| 评级 | CVSS v3.1 | CVSS v4.0 |
|--------|-----------|-----------|
| 无（None） | 0.0 | 0.0 |
| 低（Low） | 0.1 - 3.9 | 0.1 - 3.9 |
| 中（Medium） | 4.0 - 6.9 | 4.0 - 6.9 |
| 高（High） | 7.0 - 8.9 | 7.0 - 8.9 |
| 严重（Critical） | 9.0 - 10.0 | 9.0 - 10.0 |

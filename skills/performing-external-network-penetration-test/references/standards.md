# 标准与框架 — 外部网络渗透测试（External Network Penetration Testing）

## 主要标准

### PTES（渗透测试执行标准，Penetration Testing Execution Standard）
- 网站：http://www.pentest-standard.org/
- 阶段：预约定（Pre-engagement）、情报收集（Intelligence Gathering）、威胁建模（Threat Modeling）、漏洞分析（Vulnerability Analysis）、漏洞利用（Exploitation）、后渗透（Post-Exploitation）、报告（Reporting）
- 最适用于：综合性网络渗透测试项目

### NIST SP 800-115
- 标题：信息安全测试与评估技术指南（Technical Guide to Information Security Testing and Assessment）
- URL：https://csrc.nist.gov/publications/detail/sp/800-115/final
- 覆盖范围：审查技术、目标识别、漏洞分析、规划、执行、测试后处置

### OSSTMM v3（开放源代码安全测试方法手册，Open Source Security Testing Methodology Manual）
- URL：https://www.isecom.org/OSSTMM.3.pdf
- 关注点：跨物理、无线、电信、数据网络及人为渠道的操作安全测试

### OWASP 测试指南 v4.2
- URL：https://owasp.org/www-project-web-security-testing-guide/
- 关注点：Web 应用安全测试方法论
- 作为网络层测试的补充

## 合规框架

| 框架 | 要求 | 渗透测试频率 |
|-----------|------------|-------------------|
| PCI DSS v4.0 | 要求 11.4 | 每年一次 + 重大变更后 |
| SOC 2 Type II | CC7.1 | 每年一次 |
| ISO 27001 | A.12.6, A.18.2 | 建议每年一次 |
| HIPAA | §164.308(a)(8) | 建议每年一次 |
| FedRAMP | CA-8 | 每年一次 |

## CVSS v3.1 评分参考

| 指标组 | 组成部分 |
|-------------|-----------|
| 基础分（Base Score） | 攻击向量、攻击复杂性、所需权限、用户交互、影响范围、机密性、完整性、可用性 |
| 时效分（Temporal Score） | 漏洞利用代码成熟度、修复级别、报告置信度 |
| 环境分（Environmental Score） | 修改后基础指标、安全需求 |

计算器：https://www.first.org/cvss/calculator/3.1

## CVE 与漏洞数据库

- NVD（美国国家漏洞数据库，National Vulnerability Database）：https://nvd.nist.gov/
- CVE：https://cve.mitre.org/
- Exploit-DB：https://www.exploit-db.com/
- VulnDB：https://vuldb.com/

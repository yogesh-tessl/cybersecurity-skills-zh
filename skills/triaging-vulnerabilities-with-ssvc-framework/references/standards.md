# 标准与参考 — 使用 SSVC 框架进行漏洞分诊（SSVC Vulnerability Triage）

## 主要标准

### CISA SSVC 框架
- **来源**：美国网络安全和基础设施安全局（Cybersecurity and Infrastructure Security Agency，CISA）
- **URL**：https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc
- **版本**：SSVC v2.0（2022 年由 CISA 与 SEI 修订）
- **目的**：提供基于五个决策点的漏洞优先级排序决策树方法，这些决策点与利益相关者的具体背景相关

### CERT/CC SSVC 原始研究
- **来源**：卡内基梅隆大学软件工程研究所（Carnegie Mellon University Software Engineering Institute）
- **URL**：https://certcc.github.io/SSVC/
- **出版物**："漏洞响应优先级排序：利益相关者专项漏洞分类"（Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization，2019）
- **作者**：Jonathan Spring、Eric Hatleback、Allen Householder、Art Manion、Deana Shick
- **DOI**：https://doi.org/10.1184/R1/12124386

### CVSS v3.1 和 v4.0
- **来源**：事件响应和安全团队论坛（Forum of Incident Response and Security Teams，FIRST）
- **URL**：https://www.first.org/cvss/
- **CVSS v3.1 规范**：https://www.first.org/cvss/v3.1/specification-document
- **CVSS v4.0 规范**：https://www.first.org/cvss/v4.0/specification-document
- **相关性**：SSVC 通过添加超越基础分数严重性的情境决策点来补充 CVSS

### EPSS — 漏洞利用预测评分系统（Exploit Prediction Scoring System）
- **来源**：FIRST EPSS 特别兴趣组
- **URL**：https://www.first.org/epss/
- **API 端点**：https://api.first.org/data/v1/epss
- **模型文档**：https://www.first.org/epss/model
- **相关性**：EPSS 概率分数为 SSVC 中的漏洞利用状态决策点提供信息

## 法规与合规背景

### CISA 约束性操作指令 22-01（Binding Operational Directive 22-01）
- **标题**：降低已知被利用漏洞的重大风险（Reducing the Significant Risk of Known Exploited Vulnerabilities）
- **URL**：https://www.cisa.gov/binding-operational-directive-22-01
- **相关性**：要求联邦机构在规定时限内修复 KEV 目录中的漏洞；SSVC 的修复优先级与 BOD 22-01 要求保持一致

### NIST SP 800-40 Rev 4
- **标题**：企业补丁管理规划指南（Guide to Enterprise Patch Management Planning）
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-40/rev-4/final
- **相关性**：为 SSVC 所依据的补丁管理决策提供组织背景

### NIST 网络安全框架（CSF）2.0
- **职能**：识别（IDENTIFY，ID.RA — 风险评估）
- **URL**：https://www.nist.gov/cyberframework
- **相关性**：SSVC 直接支持漏洞优先级排序的风险评估类别

## 数据来源

### CISA 已知被利用漏洞（KEV）目录
- **URL**：https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **JSON 订阅**：https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- **更新频率**：随新确认的被利用漏洞持续更新

### 美国国家漏洞数据库（NVD）
- **URL**：https://nvd.nist.gov/
- **API v2**：https://services.nvd.nist.gov/rest/json/cves/2.0
- **相关性**：提供在 SSVC 决策点中使用的 CVSS 分数和漏洞详情

### MITRE CVE 项目
- **URL**：https://cve.mitre.org/
- **CVE 列表**：https://www.cve.org/
- **相关性**：CVE 标识符是跨 SSVC 决策点链接漏洞数据的主键

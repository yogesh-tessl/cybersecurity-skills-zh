# 外部网络渗透测试 — 报告模板

## 文档控制

| 字段 | 值 |
|-------|-------|
| 客户 | [Client Name] |
| 评估类型 | 外部网络渗透测试（External Network Penetration Test） |
| 测试周期 | [Start Date] — [End Date] |
| 报告版本 | 1.0 |
| 密级 | 机密（CONFIDENTIAL） |
| 编制人 | [Tester Name]，[Certification] |
| 审核人 | [QA Reviewer] |
| 授权 ID | [PENTEST-YYYY-EXT-NNN] |

---

## 1. 执行摘要

### 1.1 评估概述
[Organization Name] 委托 [Testing Company] 对其互联网可达基础设施执行外部网络渗透测试（External Network Penetration Test）。本次评估在 [dates] 期间按照 PTES 方法论进行。

### 1.2 范围
- **IP 范围：** [CIDR ranges]
- **域名：** [domain list]
- **排除项：** [excluded assets]

### 1.3 关键发现摘要

| 严重程度 | 数量 |
|----------|-------|
| 严重 | [N] |
| 高危 | [N] |
| 中危 | [N] |
| 低危 | [N] |
| 信息 | [N] |

### 1.4 整体风险等级
**[CRITICAL / HIGH / MEDIUM / LOW]**

[整体安全态势简要说明]

### 1.5 核心战略建议
1. [建议 1]
2. [建议 2]
3. [建议 3]

---

## 2. 技术发现

### 发现 [N]：[Title]

| 属性 | 详情 |
|-----------|--------|
| 严重程度 | [Critical/High/Medium/Low] |
| CVSS v3.1 | [Score] — [Vector String] |
| CVE | [CVE-YYYY-NNNNN] |
| CWE | [CWE-NNN] |
| 受影响资产 | [IP/hostname:port] |
| 状态 | [Exploited / Validated / Potential] |

**描述：**
[漏洞详细描述]

**影响：**
[业务和技术影响]

**复现步骤：**
1. [步骤 1]
2. [步骤 2]
3. [步骤 3]

**证据：**
![截图](./evidence/finding_N_screenshot.png)

```
[终端输出 / HTTP 请求响应]
```

**修复措施：**
- [主要修复方案]
- [替代缓解措施]
- [检测建议]

**参考资料：**
- [CVE/安全公告链接]
- [厂商文档]

---

## 3. 测试方法

### 3.1 框架
- PTES（渗透测试执行标准）
- OWASP Testing Guide v4.2
- MITRE ATT&CK 框架

### 3.2 使用工具

| 工具 | 版本 | 用途 |
|------|---------|---------|
| Nmap | [ver] | 端口扫描、服务枚举 |
| Metasploit | [ver] | 漏洞利用框架 |
| Burp Suite Pro | [ver] | Web 应用测试 |
| Nuclei | [ver] | 漏洞扫描 |
| SQLMap | [ver] | SQL 注入测试 |
| Hashcat | [ver] | 密码破解 |

### 3.3 测试时间线

| 日期 | 阶段 | 活动 |
|------|-------|-----------|
| [Date] | 侦察 | OSINT、子域枚举、端口扫描 |
| [Date] | 漏洞分析 | 自动化与手工扫描 |
| [Date] | 漏洞利用 | 服务与 Web 应用利用 |
| [Date] | 后渗透 | 权限提升、证据收集 |
| [Date] | 报告 | 发现记录与质检 |

---

## 4. 附录

### A. 完整扫描结果
[作为单独文件附件]

### B. 发现的网络拓扑
[网络示意图]

### C. 已获取的凭据
| 来源 | 账户类型 | 获取方法 |
|--------|-------------|--------|
| [Service] | [Role] | [Attack method] |

### D. 术语表

| 术语 | 定义 |
|------|-----------|
| CVSS | 通用漏洞评分系统（Common Vulnerability Scoring System） |
| CVE | 通用漏洞与暴露（Common Vulnerabilities and Exposures） |
| RCE | 远程代码执行（Remote Code Execution） |
| PTES | 渗透测试执行标准（Penetration Testing Execution Standard） |

---

*本文件密级为机密，仅供 [Client Name] 使用。*

# 标准与参考资料：实施 Proofpoint 邮件安全网关

## 行业标准
- **NIST SP 800-177 Rev.1**：可信电子邮件 - 邮件安全部署指南
- **RFC 7208**：SPF（Sender Policy Framework）- 授权域名在电子邮件中的使用
- **RFC 6376**：DKIM（DomainKeys Identified Mail）签名
- **RFC 7489**：DMARC（Domain-based Message Authentication, Reporting & Conformance）
- **CIS Controls v8 控制项 9**：电子邮件与 Web 浏览器保护

## MITRE ATT&CK 参考
- **T1566.001**：鱼叉式钓鱼（Spearphishing）：附件
- **T1566.002**：鱼叉式钓鱼：链接
- **T1566.003**：鱼叉式钓鱼：通过服务
- **T1534**：内部鱼叉式钓鱼
- **T1598**：钓鱼获取信息
- **T1114.003**：邮件收集：邮件转发规则

## Proofpoint 专项参考
- **Proofpoint Email Protection (PPS)**：本地化邮件防护平台
- **Proofpoint on Demand (PoD)**：云托管邮件安全服务
- **Proofpoint TAP (Targeted Attack Protection)**：高级威胁检测
- **Proofpoint TRAP (Threat Response Auto-Pull)**：投递后补救措施
- **Proofpoint Nexus Threat Graph**：跨客户威胁情报（Threat Intelligence）

## 合规对齐

| 框架 | 控制项 | 描述 |
|---|---|---|
| SOC 2 | CC6.1 | 逻辑与物理访问控制 |
| HIPAA | 164.312(a)(1) | ePHI 访问控制 |
| PCI DSS 4.0 | 5.2 | 反恶意软件解决方案 |
| NIST CSF 2.0 | PR.DS-1 | 静态与传输中的数据保护 |
| ISO 27001 | A.8.23 | Web 过滤 |

## 邮件安全网关市场
- Proofpoint 每天处理超过 28 亿封邮件（2024 年数据）
- Gartner 邮件安全魔力象限领导者（2019-2024 年）
- 超过 50% 的《财富》100 强企业使用 Proofpoint

# 标准 — 服务账户审计（Service Account Audit）

## NIST 标准
- **NIST SP 800-53 Rev 5**：AC-2, AC-2(3), AC-6, IA-5, AU-6
- **NIST SP 800-171**：3.1.1, 3.1.2, 3.5.1, 3.5.2

## 行业框架
- **CIS Controls v8**：控制 5.3 — 禁用休眠账户，控制 5.4 — 限制管理员权限
- **MITRE ATT&CK**：T1078（有效账户，Valid Accounts），T1136（创建账户，Create Account）
- **PCI DSS 4.0**：7.2.5 — 审查用户访问，8.6 — 应用/系统账户管理
- **SOX 第 404 条**：财务系统服务账户访问控制

## 工具
- **Microsoft AD**：Get-ADServiceAccount、Get-ADUser（含 SPN 过滤器）
- **AWS IAM**：Access Analyzer、凭据报告（Credential Report）、IAM Access Advisor
- **Azure Entra ID**：服务主体报告、应用注册审计
- **CyberArk DNA**：自动化特权账户发现
- **Stealthbits (Netwrix)**：服务账户发现与监控

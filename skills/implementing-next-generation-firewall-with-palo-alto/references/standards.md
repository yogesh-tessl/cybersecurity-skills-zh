# 标准与框架 - Palo Alto 下一代防火墙（NGFW）

## 行业标准

- **NIST SP 800-41 Rev 1** - 防火墙和防火墙策略指南
- **NIST SP 800-53 Rev 5** - SC-7（边界保护）、AC-4（信息流强制执行）
- **CIS Controls v8** - 控制 4（安全配置）、控制 9（电子邮件和 Web 浏览器保护）、控制 13（网络监控和防御）
- **PCI DSS v4.0** - 要求 1（安装和维护网络安全控制）
- **ISO 27001:2022** - A.13.1（网络安全管理）

## Palo Alto 特定标准

- **PAN-OS 安全配置基准** - Palo Alto 防火墙的 CIS 基准
- **完成 NGFW 部署的最佳实践** - docs.paloaltonetworks.com
- **安全策略最佳实践** - 基于应用的规则、区域分段
- **SSL 解密最佳实践** - 证书管理、排除类别
- **威胁防护最佳实践** - AV、AS、VP、URL、WildFire 的配置文件配置

## 合规映射

| 控制 | PAN-OS 功能 |
|---------|---------------|
| 访问控制（AC-4） | 使用 App-ID 和 User-ID 的安全策略 |
| 边界保护（SC-7） | 具有区域间策略的基于区域的架构 |
| 恶意代码防护（SI-3） | WildFire、Anti-Virus、Anti-Spyware 配置文件 |
| 审计与问责（AU-3） | 流量、威胁、URL、WildFire 日志记录 |
| 加密（SC-8） | SSL/TLS 解密和检查 |
| DoS 防护（SC-5） | 具有洪泛阈值的区域防护配置文件 |

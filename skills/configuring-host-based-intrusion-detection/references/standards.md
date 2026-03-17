# 标准与参考 - 配置基于主机的入侵检测

## 主要标准

### NIST SP 800-94 Rev 1 - 入侵检测和防御系统指南
- **发布机构**：NIST
- **范围**：基于主机的 IDPS 的架构、部署和管理

### PCI DSS 4.0 要求 11.5 - 文件完整性监控
- **发布机构**：PCI SSC
- **要求**：部署 FIM 以告警未经授权的关键文件修改
- **范围**：范围内系统的系统文件、配置文件、内容文件

### CIS Control 3 - 数据保护（v8）
- **发布机构**：CIS
- **关联性**：子控制 3.14 要求监控未授权的敏感数据更改

## 合规映射

| 框架 | 要求 | HIDS 覆盖 |
|-----------|------------|--------------|
| PCI DSS 4.0 | 11.5.2 - 已部署 FIM 机制 | Wazuh syscheck 模块 |
| NIST 800-53 | SI-7 软件、固件和信息完整性 | 文件完整性监控 |
| NIST 800-53 | SI-4 系统监控 | HIDS 日志分析和告警 |
| HIPAA | 164.312(b) - 审计控制 | 文件访问和变更监控 |
| ISO 27001 | A.12.4.1 - 事件日志 | HIDS 事件收集和分析 |

## 支持参考

- **Wazuh 文档**：https://documentation.wazuh.com/
- **OSSEC 文档**：https://www.ossec.net/docs/
- **Wazuh FIM 参考**：https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/
- **Wazuh 规则集**：https://github.com/wazuh/wazuh-ruleset

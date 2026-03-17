# 标准与参考资料 - 检测终端日志中的防御规避技术

## 主要标准

### MITRE ATT&CK TA0005 - 防御规避（Defense Evasion）
- **URL**: https://attack.mitre.org/tactics/TA0005/
- **范围**: 43 种技术及 80 多种子技术，涵盖防御规避
- **关键技术**: T1055（进程注入）、T1070（痕迹清除）、T1036（伪装）、T1218（系统二进制代理执行）、T1562（削弱防御）

### Sigma Detection Rules
- **URL**: https://github.com/SigmaHQ/sigma
- **范围**: 社区维护的厂商无关格式检测规则
- **规避规则**: rules/windows/process_creation/proc_creation_win_*, rules/windows/sysmon/

### LOLBAS Project
- **URL**: https://lolbas-project.github.io/
- **范围**: 可用于防御规避的 Windows 二进制文件目录，附带检测建议

## 合规映射

| 框架 | 要求 | 检测覆盖 |
|-----------|------------|-------------------|
| NIST 800-53 | SI-4 系统监控 | 通过终端日志记录检测规避行为 |
| NIST 800-53 | AU-6 审计记录审查 | 日志分析以发现篡改指标 |
| PCI DSS 4.0 | 10.4.1 - 审计日志审查 | 自动检测日志篡改 |
| ISO 27001 | A.12.4.1 - 事件日志记录 | 安全日志完整性监控 |

## 辅助参考资料

- **Sysmon 配置**: https://github.com/SwiftOnSecurity/sysmon-config
- **Olaf Hartong Sysmon Modular**: https://github.com/olafhartong/sysmon-modular
- **SANS Hunt Evil Poster**: 可疑 Windows 进程行为综合指南
- **Elastic Detection Rules**: https://github.com/elastic/detection-rules

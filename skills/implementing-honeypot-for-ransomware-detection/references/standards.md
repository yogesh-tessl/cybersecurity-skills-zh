# 标准与参考 - 用于勒索软件检测的蜜罐

## MITRE ATT&CK
- T1486：针对影响进行数据加密（通过诱饵文件修改检测）
- T1021.002：SMB/Windows 管理共享（通过蜜罐共享访问检测）
- T1083：文件和目录发现（通过浏览蜜罐文件夹检测）

## NIST SP 800-53 Rev 5
- SI-4：系统监控（蜜罐作为监控组件）
- AU-6：审计记录审查、分析和报告（诱饵文件审计日志）

## CIS Controls v8
- 控制 13.1：集中化安全事件告警（将蜜罐告警集成到 SIEM）
- 控制 13.8：部署入侵检测/防御系统

## 工具文档
- Thinkst Canary：https://canary.tools/
- Canarytokens：https://canarytokens.org/
- OpenCanary：https://github.com/thinkst/opencanary
- FSRM：https://learn.microsoft.com/en-us/windows-server/storage/fsrm/fsrm-overview
- Elastic 勒索软件防护：https://www.elastic.co/security-labs/ransomware-in-the-honeypot-how-we-capture-keys

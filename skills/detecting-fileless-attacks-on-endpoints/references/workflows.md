# 工作流程
## 无文件攻击（Fileless Attack）检测
```
[启用遥测（Sysmon、PS 日志、AMSI）] → [按技术构建检测规则]
  → [在 SIEM 中部署规则] → [对历史无文件指标进行威胁狩猎（Threat Hunt）]
  → [对告警进行分诊（Triage）] → [对确认事件进行内存取证（Memory Forensics）调查]
  → [从内存分析中提取 IOC] → [调优检测规则]
```

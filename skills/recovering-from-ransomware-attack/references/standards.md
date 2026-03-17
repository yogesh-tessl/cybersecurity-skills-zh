# 标准与参考 — 从勒索软件攻击中恢复（Recovering from Ransomware Attack）

## 框架
- NIST SP 800-61r3：计算机安全事件处理指南（恢复阶段，Computer Security Incident Handling Guide）
- NIST IR 8374：勒索软件风险管理 — 恢复部分
- CISA #StopRansomware 指南：恢复检查清单
- CIS Controls v8：控制 11（数据恢复，Data Recovery）
- NIST CSF 2.0：恢复职能（RC.RP, RC.CO）

## AD 恢复
- 微软：AD 林恢复指南 — https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-guide
- DSInternals：https://github.com/MichaelGrafnetter/DSInternals
- krbtgt 重置指南：https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-resetting-the-krbtgt-password

## MITRE ATT&CK（恢复验证）
- T1053：计划任务/作业（Scheduled Task/Job，需检查的持久化）
- T1543：创建或修改系统进程（Create or Modify System Process，需检查的持久化）
- T1547：启动或登录自启动执行（Boot or Logon Autostart Execution，需检查的持久化）
- T1558.001：黄金票据（Golden Ticket，必须重置 krbtgt）
- T1098：账户操控（Account Manipulation，检查后门账户）

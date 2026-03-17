# AD 入侵调查的标准与框架

## NIST SP 800-61 Rev 2 - 计算机安全事件处置指南
- 提供事件响应生命周期：准备、检测与分析、遏制、根除与恢复、事后活动
- AD 入侵调查遵循全部四个阶段，重点在于界定身份入侵的范围

## CISA 告警：检测和缓解 Active Directory 入侵
- 发布的 AD 特定威胁和检测方法指南
- 涵盖 DCSync、黄金票据（Golden Ticket）、白银票据（Silver Ticket）和 Kerberoasting 攻击
- 建议分层管理、Protected Users 组和凭据卫生
- 参考：https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises

## MITRE ATT&CK 框架 - 凭据访问战术
- T1003.006：OS 凭据转储 - DCSync
- T1558.001：窃取或伪造 Kerberos 票据 - 黄金票据
- T1558.002：窃取或伪造 Kerberos 票据 - 白银票据
- T1558.003：窃取或伪造 Kerberos 票据 - Kerberoasting
- T1550.002：使用替代认证材料 - 哈希传递
- T1484.001：域策略修改 - 组策略修改
- T1098：账户操控

## Microsoft 安全最佳实践
- Active Directory 分层管理模型
- 域管理任务的特权访问工作站（PAW）
- Microsoft Advanced Threat Analytics (ATA) / Defender for Identity
- LAPS（本地管理员密码解决方案）部署
- Protected Users 安全组执行
- 参考：https://learn.microsoft.com/en-us/security/privileged-access-workstations/overview

## Active Directory 的 CIS 基准
- CIS Microsoft Windows Server 基准用于 DC 加固
- 密码策略要求（最少 14 个字符）
- 账户锁定策略配置
- 安全事件日志的审计策略设置
- GPO 安全基准配置

## SANS FOR500 - Windows 取证分析
- Windows 制品分析方法论
- 持久化检测的注册表分析
- 认证跟踪的事件日志取证
- AD 入侵的时间线分析技术

## Semperis 身份取证与事件响应（IFIR）
- AD 专项取证方法论
- 复制元数据分析
- 变更跟踪和回滚能力
- 森林恢复程序
- 参考：https://www.semperis.com/solutions/active-directory-breach-forensics/

## 用于 AD 监控的关键 Windows 安全事件 ID
- Microsoft 安全审计事件文档
- 用于域控制器的高级审计策略配置
- Kerberos 事件日志记录要求
- 目录服务访问审计

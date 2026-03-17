# API 参考：SOC 2 Type II 审计准备

## 信任服务标准（TSC）类别

| 类别 | 系列 | 是否必选 | 关注点 |
|----------|--------|----------|-------|
| 安全性 | CC1-CC9 | 必选 | 防止未授权访问 |
| 可用性 | A1 | 可选 | 系统正常运行时间和可用性 |
| 处理完整性 | PI1 | 可选 | 准确且完整的处理 |
| 保密性 | C1 | 可选 | 保密数据保护 |
| 隐私性 | P1-P8 | 可选 | 个人信息处理 |

## 通用标准系列

| 系列 | 关注点 | 关键控制措施 |
|--------|-------|-------------|
| CC6.1 | 逻辑访问 | MFA、SSO、RBAC 实施 |
| CC6.3 | 访问权限移除 | 离职后 24 小时内取消账号 |
| CC6.6 | 访问审查 | 季度用户访问认证 |
| CC7.1 | 检测 | SIEM 监控、漏洞扫描 |
| CC7.2 | 事件响应 | IR 计划、桌面演练 |
| CC8.1 | 变更管理 | 审批工作流、测试、回滚 |

## 证据收集频率

| 频率 | 预期样本数 | 示例 |
|-----------|-----------------|----------|
| 持续 | 1+ 个配置证明 | SSO MFA 配置、防火墙规则 |
| 按事件 | 总体样本 | 变更工单、离职记录 |
| 每周 | 每年 52 个 | 漏洞扫描报告 |
| 每月 | 每年 12 个 | 访问审查摘要 |
| 每季度 | 每年 4 个 | 访问认证活动 |
| 每年 | 每年 1 个 | 渗透测试、风险评估 |

## GRC 平台

| 平台 | 用途 |
|----------|---------|
| Vanta | 自动化 SOC 2 证据收集 |
| Drata | 持续合规监控 |
| Secureframe | SOC 2 准备就绪与证据管理 |
| AuditBoard | 企业级 GRC 和审计管理 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `json` | stdlib | 控制矩阵和报告生成 |
| `datetime` | stdlib | 审计期间和证据日期跟踪 |
| `collections` | stdlib | 标准覆盖情况聚合 |

## 参考资料

- AICPA TSC 2017：https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2
- COSO 2013 框架：https://www.coso.org/guidance-on-ic
- Secureframe SOC 2 指南：https://secureframe.com/hub/soc-2/trust-services-criteria
- Vanta SOC 2：https://www.vanta.com/collection/soc-2

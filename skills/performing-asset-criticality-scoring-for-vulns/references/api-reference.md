# 资产关键性评分用于漏洞优先级 — API 参考

## 关键性评分因素

| 因素 | 权重 | 描述 |
|--------|--------|-------------|
| 数据敏感性 | 0.25 | 存储/处理数据的分类 |
| 业务功能 | 0.20 | 收入/运营重要性 |
| 监管范围 | 0.15 | 适用的合规框架 |
| 网络暴露 | 0.20 | 面向互联网与物理隔离 |
| 可恢复性 | 0.10 | 恢复时间和能力 |
| 用户数量 | 0.10 | 受影响的用户数 |

## 数据敏感性级别

| 级别 | 分数 | 示例 |
|-------|-------|---------|
| 公开 | 1 | 营销网站、公开文档 |
| 内部 | 2 | 内部维基、员工工具 |
| 保密 | 3 | 财务报告、源代码 |
| PII | 4 | 客户姓名、邮箱、地址 |
| PCI/PHI | 5 | 信用卡数据、健康记录 |

## 关键性等级

| 等级 | 分数范围 | 名称 | 修复 SLA（严重） |
|------|------------|------|---------------------------|
| 1 | >= 4.0 | 皇冠宝石 | 24 小时 |
| 2 | 3.0 - 3.9 | 业务关键 | 48 小时 |
| 3 | 2.0 - 2.9 | 重要 | 7 天 |
| 4 | 1.5 - 1.9 | 标准 | 14 天 |
| 5 | < 1.5 | 低影响 | 30 天 |

## 风险调整优先级公式

```
adjusted_priority = min(CVSS_score * tier_multiplier, 10.0)
等级乘数：{1: 1.5, 2: 1.3, 3: 1.0, 4: 0.8, 5: 0.5}
```

## CSV 清单格式

```csv
hostname,data_classification,business_function,regulatory_scope,network_exposure,recoverability,user_count
db-prod-01,pci,revenue-generating,pci-dss,dmz,manual-recovery,50000
web-staging,internal,staging,none,vpn-accessible,auto-recovery,10
```

## 集成点

| 系统 | 用途 |
|--------|---------|
| CMDB（ServiceNow、Qualys） | 资产元数据来源 |
| 漏洞扫描器 | 风险调整的 CVSS 分数 |
| 工单系统（Jira、ServiceNow） | SLA 驱动的修复跟踪 |
| SIEM | 告警优先级富化 |

## 外部参考

- [NIST SP 800-30 风险评估](https://csrc.nist.gov/publications/detail/sp/800-30/rev-1/final)
- [FIRST CVSS v3.1 规范](https://www.first.org/cvss/v3.1/specification-document)
- [CISA 利益相关方特定漏洞分类](https://www.cisa.gov/ssvc)

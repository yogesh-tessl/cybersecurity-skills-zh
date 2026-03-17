# API 参考：使用 SSVC 框架对漏洞进行分类

## SSVC 决策结果

| 决策 | 行动 | 时间线 |
|----------|--------|----------|
| Act（立即行动） | 需要立即修复 | 24-48 小时 |
| Attend（关注） | 紧急，在当前周期内优先处理 | 1-2 周 |
| Track*（重点跟踪） | 密切监控，安排修复 | 下一个补丁周期 |
| Track（跟踪） | 标准漏洞管理 | 常规节奏 |

## SSVC 决策点

| 决策点 | 可选值 | 描述 |
|----------------|--------|-------------|
| Exploitation（利用状态） | none、poc、active | 当前漏洞利用活动 |
| Technical Impact（技术影响） | partial、total | 被利用后的受损范围 |
| Automatability（可自动化性） | no、yes | 漏洞利用是否可以自动化 |
| Mission Prevalence（任务普遍性） | minimal、support、essential | 资产对任务的重要性 |

## 数据丰富 API

| API | 端点 | 用途 |
|-----|----------|---------|
| CISA KEV | `known_exploited_vulnerabilities.json` | 主动利用检查 |
| FIRST EPSS | `api.first.org/data/v1/epss?cve=` | 漏洞利用概率 |
| NVD | `services.nvd.nist.gov/rest/json/cves/2.0` | CVSS 评分、CWE |

## 决策树关键路径

| 利用状态 | 技术影响 | 可自动化性 | 任务普遍性 | 决策 |
|-------------|--------|----------------|------------|----------|
| Active | Total | 任意 | 任意 | Act |
| Active | Partial | Yes | 任意 | Act |
| Active | Partial | No | Essential | Act |
| Active | Partial | No | Support | Attend |
| PoC | Total | Yes | 任意 | Attend |
| PoC | Total | No | 任意 | Track* |
| PoC | Partial | 任意 | 任意 | Track* |
| None | Total | 任意 | 任意 | Track* |
| None | Partial | 任意 | 任意 | Track |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | CISA KEV 和 EPSS API 查询 |
| `json` | stdlib | 报告生成 |
| `pathlib` | stdlib | 输出目录管理 |

## 参考资料

- CISA SSVC 指南：https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc
- SEI SSVC 论文：https://resources.sei.cmu.edu/library/asset-view.cfm?assetid=653459
- FIRST EPSS：https://www.first.org/epss/
- CISA KEV：https://www.cisa.gov/known-exploited-vulnerabilities-catalog

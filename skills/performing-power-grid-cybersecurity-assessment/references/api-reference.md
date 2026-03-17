# API参考 — 执行电力电网网络安全评估

## 使用的库
- **csv**: 解析和生成NERC CIP评估CSV文件

## CLI接口
```
python agent.py template [--output nerc_cip_template.csv]
python agent.py assess --csv completed_assessment.csv
python agent.py esp --firewall-csv esp_rules.csv
```

## 核心函数

### `generate_assessment_template(output_file)` — 创建NERC CIP检查表
生成包含11个CIP标准所有要求的CSV文件。

### `assess_compliance(assessment_csv)` — 按标准评分合规性
计算每个CIP标准的通过/失败率。列出所有差距发现。

### `assess_esp_security(firewall_csv)` — 电子安全边界审计
检查：allow-from-any规则、allow-any-protocol、缺少default-deny。

## 涵盖的NERC CIP标准（11项）
| 标准 | 标题 | 检查项数 |
|------|------|---------|
| CIP-002 | BES网络系统分类 | 3 |
| CIP-003 | 安全管理控制 | 3 |
| CIP-004 | 人员与培训 | 3 |
| CIP-005 | 电子安全边界 | 4 |
| CIP-006 | 物理安全 | 3 |
| CIP-007 | 系统安全管理 | 4 |
| CIP-008 | 事件报告 | 3 |
| CIP-009 | 恢复计划 | 3 |
| CIP-010 | 配置变更管理 | 3 |
| CIP-011 | 信息保护 | 3 |
| CIP-013 | 供应链风险管理 | 3 |

## 依赖
无需外部包 — 仅使用Python标准库。

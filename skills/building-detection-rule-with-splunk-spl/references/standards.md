# 标准参考 - Splunk SPL 检测规则

## 行业标准

### MITRE ATT&CK 框架

- 检测规则分类的首选映射标准
- 最新版本为 v18.1（2025 年 12 月）
- 使用 ATT&CK Navigator 进行可视化覆盖率映射

### Splunk 通用信息模型（CIM）

- 数据归一化的标准字段命名规范
- 数据模型：Authentication、Network_Traffic、Endpoint、Web、Email
- 支持跨数据源类型的关联搜索

### NIST SP 800-92 - 《计算机安全日志管理指南》

- 日志管理规划与策略指导
- 定义日志收集、分析和保留最佳实践

### NIST SP 800-61 Rev 2 - 《计算机安全事件处理指南》

- 事件检测与分析程序
- 定义告警的严重性分类标准

## Splunk Enterprise Security 资源

### 关联搜索框架（Correlation Search Framework）

- 支持带自适应响应动作的定时搜索
- 基于风险的告警（RBA）按实体聚合风险事件
- Notable Event 是 SOC 分析师审查的主要输出形式

### 数据模型加速（Data Model Acceleration）

- tstats 提供基于摘要的快速搜索
- 生产关联搜索需要加速数据模型
- CIM 合规性确保跨数据源检测能力

### 关键 Splunk SPL 检测命令

| 命令 | 用途 |
|------|------|
| `stats` | 按字段聚合事件 |
| `tstats` | 对加速数据模型进行快速搜索 |
| `eventstats` | 在事件内联添加聚合统计 |
| `streamstats` | 对有序事件进行滚动统计 |
| `transaction` | 将关联事件分组为事务 |
| `lookup` | 使用外部数据丰富事件 |
| `where` | 使用布尔表达式过滤结果 |
| `eval` | 创建计算字段 |

## 检测工程成熟度模型（Detection Engineering Maturity Model）

### 等级 1 - 基础阈值规则

- 简单的基于计数的阈值
- 单一数据源关联

### 等级 2 - 多源关联

- 跨数据源事件关联
- 资产与身份信息丰富

### 等级 3 - 行为分析

- 基线偏差检测
- 用户和实体行为画像

### 等级 4 - 基于风险的告警（RBA）

- 按实体累积风险评分
- 上下文感知的严重性分配

### 等级 5 - 自动化响应

- 自适应响应动作集成
- 由 Notable Event 触发 SOAR Playbook

# 时间线分析标准与框架

## NIST SP 800-86 - 取证技术整合指南
- 提供数字证据收集、检查和分析指南
- 强调事件调查中时间线重建的重要性
- 定义取证分析的证据处理程序

## SANS FOR508 - 高级事件响应、威胁狩猎与数字取证
- 超级时间线（Super timeline）创建方法论
- 时间线构建的证据源优先级
- Plaso/log2timeline 制品解析技术
- APT 检测的时间线分析

## RFC 3339 / ISO 8601 - 时间戳标准化
- 时间线中日期和时间表示的标准格式
- Timesketch 将所有时间戳标准化为 UTC ISO 8601 格式
- 确保跨多种来源的一致时间顺序

## DFRWS（数字取证研究研讨会，Digital Forensic Research Workshop）标准
- 取证时间线分析研究与最佳实践
- Timesketch 作为参考实现在 DFRWS 会议上发布
- 数字取证中的证据完整性与监管链

## Plaso/log2timeline 文档
- 200+ 种制品类型的官方解析器文档
- 用于定向证据收集的过滤文件语法
- Timesketch 集成的输出格式规范
- 参考：https://plaso.readthedocs.io/

## OpenSearch/Elasticsearch 索引标准
- 事件存储和检索优化
- 大型调查的索引生命周期管理
- 高级时间线搜索的查询 DSL

## Sigma 检测标准
- 面向 SIEM 系统的开放签名格式
- Timesketch Sigma 分析器集成
- 常见攻击模式的社区检测规则
- 参考：https://github.com/SigmaHQ/sigma

## MITRE ATT&CK Framework 集成
- 将时间线事件映射到 ATT&CK 技术
- 基于战术的时间线分段
- 攻击链重建方法论

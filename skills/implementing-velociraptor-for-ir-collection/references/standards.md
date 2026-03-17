# Velociraptor IR 采集的标准与框架

## NIST SP 800-86 - 数字取证技术集成指南
- 数字调查的证据采集程序
- 取证数据的证据监管链要求
- 易失性与非易失性证据的优先级排序

## ForensicArtifacts 标准
- Velociraptor 使用的基于 YAML 的制品定义格式
- 跨平台制品存储库
- 社区贡献的制品定义
- 参考：https://github.com/ForensicArtifacts/artifacts

## SANS DFIR 采集标准
- FOR500：Windows 取证分析制品优先级排序
- FOR508：高级事件响应采集方法论
- 证据采集的易失性顺序
- 分诊采集最佳实践

## Velociraptor 查询语言（VQL）参考
- 类 SQL 的终端查询语言
- 用于扩展采集能力的插件系统
- 制品定义 YAML 格式
- 参考：https://docs.velociraptor.app/docs/vql/

## MITRE ATT&CK 框架
- 制品与 ATT&CK 技术的映射
- 面向检测的采集策略
- 威胁驱动的制品选择
- 参考：https://attack.mitre.org/

## Sigma 检测标准
- Velociraptor 支持在终端上执行 Sigma 规则
- 无需 SIEM 转发，直接分析事件日志
- 社区检测规则集成
- 参考：https://github.com/SigmaHQ/sigma

## CISA 推荐实践
- Velociraptor 被列为 CISA 推荐工具
- 联邦事件响应程序
- 证据保全要求
- 参考：https://www.cisa.gov/resources-tools/services/velociraptor

## Rapid7 集成标准
- InsightIDR SIEM 集成文档
- 托管检测与响应工作流
- Velociraptor 告警转发规范

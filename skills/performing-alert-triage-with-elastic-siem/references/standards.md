# 标准与参考资料 - 使用 Elastic SIEM 进行告警分诊

## Elastic 公共模式（ECS）

ECS 是 Elasticsearch 数据的标准化字段命名规范。所有 Elastic 安全检测和分诊工作流均依赖 ECS 合规性。

### 分诊的关键 ECS 字段类别

| 类别 | 字段 | 用途 |
|---|---|---|
| 基础 | `@timestamp`、`message`、`tags` | 事件时间与分类 |
| Agent | `agent.name`、`agent.type` | 数据源识别 |
| 主机 | `host.name`、`host.ip`、`host.os` | 受影响系统上下文 |
| 用户 | `user.name`、`user.domain` | 身份溯源 |
| 进程 | `process.name`、`process.pid`、`process.command_line` | 执行上下文 |
| 网络 | `source.ip`、`destination.ip`、`destination.port` | 网络活动 |
| 文件 | `file.name`、`file.hash.sha256`、`file.path` | 文件相关事件 |
| 威胁 | `threat.tactic.name`、`threat.technique.id` | MITRE ATT&CK 映射 |

## MITRE ATT&CK 集成

Elastic Security 将检测规则和告警映射到 MITRE ATT&CK 战术和技术，为分诊优先级排序提供统一分类标准。

## NIST SP 800-61 Rev 2

分诊与 NIST 事件处置阶段保持一致：
- 检测与分析（分诊是该阶段的核心）
- 基于功能影响、信息影响和可恢复性的优先级排序

## SOC 成熟度模型

### 分诊能力级别

| 级别 | 能力 |
|---|---|
| 1 级 | 单告警人工审查 |
| 2 级 | 带关联的分组告警分诊 |
| 3 级 | 带自动化富化的 AI 辅助分诊 |
| 4 级 | 带人工监督的自动化分类 |
| 5 级 | 基于例外的完全自主分诊 |

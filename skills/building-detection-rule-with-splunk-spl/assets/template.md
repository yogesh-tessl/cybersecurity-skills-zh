# Splunk SPL 检测规则模板

## 规则元数据

| 字段 | 值 |
|---|---|
| 规则名称 | |
| 规则 ID | |
| 描述 | |
| 作者 | |
| 创建日期 | |
| 最后修改 | |
| 严重性 | |
| MITRE ATT&CK | |
| 数据源 | |
| 状态 | 草稿 / 测试中 / 生产 / 已退役 |

## SPL 查询

```spl
| tstats summariesonly=true count
    from datamodel=<DataModel>
    where <conditions>
    by <fields>, _time span=<interval>
| rename "<DataModel>.*" as *
| stats <aggregation> by <grouping_fields>
| where <threshold_condition>
| lookup asset_lookup ip as src OUTPUT asset_name, asset_priority
| lookup identity_lookup identity as user OUTPUT department, manager
| eval severity=case(<critical_condition>, "critical", <high_condition>, "high", true(), "medium")
| eval description="<dynamic description string>"
| eval mitre_technique="<T-number>"
```

## 检测逻辑

### 本规则检测的内容
<!-- 描述被检测的攻击者行为 -->

### 所需数据源
<!-- 列出所有必需的数据源及其 sourcetype -->

| 来源 | Sourcetype | 索引 | 必要字段 |
|---|---|---|---|
| | | | |

### 阈值设定依据
<!-- 说明选择该阈值的原因 -->

### 增强详情
<!-- 列出使用的 lookup 和威胁情报来源 -->

## 测试计划

### 真实阳性测试
<!-- 描述如何模拟攻击以验证检测效果 -->

```
步骤 1：
步骤 2：
步骤 3：
预期结果：
```

### 误报分析
<!-- 记录已知触发此规则的正常场景 -->

| 场景 | 来源 | 缓解措施 |
|---|---|---|
| | | |

## 调优历史

| 日期 | 变更内容 | 变更原因 | 影响 |
|---|---|---|---|
| | | | |

## 关联搜索配置

```
调度：*/15 * * * *
时间窗口：earliest=-20m latest=now
告警抑制：1h by src_ip
Notable 事件安全域：threat
自适应响应：<actions>
```

## 分析师指引

### 分诊（Triage）步骤
1.
2.
3.

### 升级标准
-

### 相关规则
-

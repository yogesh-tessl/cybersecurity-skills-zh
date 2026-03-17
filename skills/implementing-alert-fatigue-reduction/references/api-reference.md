# API 参考：实施告警疲劳减少措施

## 依赖库

### splunk-sdk（Splunk Python SDK）
- **安装**：`pip install splunk-sdk`
- **文档**：https://dev.splunk.com/enterprise/docs/devtools/python/sdk-python/
- `splunklib.client.connect(host, port, username, password)` -- 连接到 Splunk
- `service.jobs.create(query)` -- 执行搜索查询
- `job.is_done()` -- 检查搜索作业是否完成
- `job.results(output_mode="json")` -- 以 JSON 格式获取结果
- `splunklib.results.JSONResultsReader(stream)` -- 解析 JSON 结果

### Splunk ES Notable Events API
- **端点**：`/services/notable_update`
- **方法**：POST 更新 notable 事件状态
- **字段**：`status`、`urgency`、`owner`、`comment`、`ruleUIDs`
- **状态值**：`0`（未分配）、`1`（新建）、`2`（处理中）、`5`（已解决）

## 关键 SPL 查询

| 用途 | 关键函数 |
|------|----------|
| 告警量分析 | `stats count by rule_name`、`eval fp_rate` |
| 基于风险告警 | `collect index=risk`、`eval risk_score` |
| 告警合并 | `dedup src, rule_name span=300` |
| 容量计算 | `bin _time span=1d`、`stats avg(daily_alerts)` |
| 分级路由 | `eval routing = case(urgency, ...)` |

## 基于风险告警（RBA）框架
- 风险贡献替代单独告警
- `index=risk` 存储每实体的累计风险分数
- 仅当 `total_risk >= 75` 时触发阈值告警
- 典型风险分数范围：5（低）到 50（严重）

## 指标目标

| 指标 | 目标 |
|------|------|
| 误报率 | 每条生产规则 < 30% |
| 每班每位分析师告警量 | 40-60 条（可管理范围） |
| 信噪比 | > 1.0 |
| MTTD | 严重告警 15 分钟内 |
| MTTR | 高严重性告警 4 小时内 |

## 外部参考
- Splunk ES RBA 文档：https://docs.splunk.com/Documentation/ES/latest/Admin/RBA
- Splunk SDK Python：https://github.com/splunk/splunk-sdk-python
- MITRE ATT&CK 检测：https://attack.mitre.org/resources/

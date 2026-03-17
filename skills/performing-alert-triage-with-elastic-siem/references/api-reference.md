# 使用 Elastic SIEM 进行告警分诊 - API 参考

## elasticsearch-py 客户端

### 连接
```python
from elasticsearch import Elasticsearch
es = Elasticsearch(
    hosts=["https://elastic:9200"],
    api_key="base64-api-key",
    verify_certs=True
)
```

### SIEM 信号索引
Elastic Security 将告警存储在 `.siem-signals-<space>-*` 索引中。

## 查询告警

### 搜索开放告警
```python
es.search(
    index=".siem-signals-*",
    query={"bool": {"must": [
        {"range": {"@timestamp": {"gte": "now-24h"}}},
        {"term": {"signal.status": "open"}}
    ]}},
    sort=[{"@timestamp": {"order": "desc"}}],
    size=500
)
```

### 告警字段

| 字段 | 路径 | 描述 |
|-------|------|-------------|
| 规则名称 | `signal.rule.name` | 触发的检测规则 |
| 规则 ID | `signal.rule.id` | 规则唯一标识符 |
| 严重性 | `signal.rule.severity` | critical、high、medium、low |
| 风险评分 | `signal.rule.risk_score` | 0-100 数值评分 |
| 状态 | `signal.status` | open、acknowledged、closed |
| 源 IP | `source.ip` | 告警来源地址 |
| 目标 IP | `destination.ip` | 告警目标地址 |
| 用户 | `user.name` | 关联用户名 |
| 主机 | `host.name` | 受影响主机名 |
| 进程 | `process.name` | 触发进程 |

### 聚合查询
```python
es.search(
    index=".siem-signals-*",
    query={"bool": {"must": [...]}},
    aggs={
        "by_severity": {"terms": {"field": "signal.rule.severity", "size": 10}},
        "by_rule": {"terms": {"field": "signal.rule.name.keyword", "size": 20}},
        "by_host": {"terms": {"field": "host.name.keyword", "size": 20}}
    },
    size=0
)
```

## 告警状态管理

### 更新告警状态
```python
es.update(
    index=".siem-signals-default-000001",
    id="alert_doc_id",
    body={"doc": {"signal": {"status": "closed"}}}
)
```

## 分诊优先级

### 严重性优先级
1. Critical（风险评分 90-100）
2. High（风险评分 70-89）
3. Medium（风险评分 40-69）
4. Low（风险评分 0-39）

### 告警聚类
同一主机在时间窗口内的告警会被分组为潜在事件。来自同一主机的三个或更多告警表明可能存在多阶段攻击。

## Elastic Security API

### 列出检测规则
```
GET /api/detection_engine/rules/_find?per_page=100
```

### 获取规则执行状态
```
GET /api/detection_engine/rules/_find_statuses
```

## 输出模式

```json
{
  "report": "elastic_siem_alert_triage",
  "total_open_alerts": 45,
  "severity_summary": {"critical": 3, "high": 12, "medium": 20, "low": 10},
  "alert_clusters": [{"host": "web01", "alert_count": 5, "max_severity": "high"}],
  "aggregations": {"by_severity": [{"key": "high", "count": 12}]}
}
```

## CLI 用法

```bash
python agent.py --host https://elastic:9200 --api-key "key" --hours 24 --output report.json
```

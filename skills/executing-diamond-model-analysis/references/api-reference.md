# API 参考：菱形模型分析 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| Python 标准库 | 3.8+ | json, dataclasses, hashlib, argparse |

## CLI 用法

```bash
python scripts/agent.py \
  --input events.json \
  --output diamond_report.json \
  --pivot-type infrastructure \
  --pivot-value "185.220.101.42"
```

## 输入格式

```json
[
  {
    "event_id": "EVT-001",
    "timestamp": "2025-01-15T14:30:00Z",
    "adversary": ["APT29"],
    "adversary_confidence": "high",
    "capabilities": ["SUNBURST", "T1071.001"],
    "infrastructure": ["185.220.101.42", "evil-redir.com"],
    "victims": ["TargetCorp"],
    "phase": "C2",
    "result": "success"
  }
]
```

## 函数

### `create_event(event_data) -> DiamondEvent`
从原始字典构建 `DiamondEvent` 数据类。如果未提供则通过 MD5 自动生成 `event_id`。

### `pivot_on_vertex(events, vertex_type, value) -> list`
返回共享指定顶点值的事件。支持在 `adversary`、`capability`、`infrastructure`、`victim` 上枢纽。

### `cluster_events(events) -> dict`
按共享的基础设施或能力值对事件进行分组。返回包含重叠事件 ID 的集群。

### `build_activity_thread(events) -> list`
按时间顺序排序事件，并分配序列号用于时间线重建。

### `generate_report(events) -> dict`
生成包含唯一实体、活动线索和集群的完整菱形模型报告。

## 数据类

### `Vertex`
字段：`vertex_type`（str）、`values`（list）、`confidence`（str）、`notes`（str）

### `DiamondEvent`
字段：`event_id`、`timestamp`、`adversary`（Vertex）、`capability`（Vertex）、`infrastructure`（Vertex）、`victim`（Vertex）、`phase`、`direction`、`result`

## 输出结构

```json
{
  "report_date": "ISO-8601",
  "total_events": 5,
  "unique_adversaries": ["APT29"],
  "unique_infrastructure": ["185.220.101.42"],
  "activity_thread": [{"sequence": 1, "event_id": "EVT-001", ...}],
  "clusters": {"clusters": [...], "total_events": 5}
}
```

# API 参考：菱形模型入侵分析 Agent

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| （仅标准库） | Python 3.8+ | 基于数据类的菱形模型事件建模 |

## CLI 用法

```bash
python scripts/agent.py --data /intel/events.json --output-dir /reports/
```

## 函数

### `DiamondEvent`（数据类）
四个顶点：adversary（对手）、capability（能力）、infrastructure（基础设施）、victim（受害者）。加上：phase（阶段）、result（结果）、confidence（置信度）、notes（备注）。

### `create_event(adversary, capability, infrastructure, victim, **kwargs) -> DiamondEvent`
从四个顶点创建菱形模型事件的工厂函数，自动生成 ID 和时间戳。

### `load_events(data_path) -> list`
从 `{"events": [...]}` 结构的 JSON 文件加载事件。

### `pivot_on_vertex(events, vertex, value) -> list`
分析枢纽：返回共享特定顶点值的所有事件。

### `build_activity_thread(events, adversary) -> dict`
按时间顺序按对手分组事件，列出能力、基础设施、受害者。

### `cluster_by_infrastructure(events) -> dict`
按共享基础设施对事件 ID 分组，用于活动识别。

### `compute_vertex_statistics(events) -> dict`
统计每个顶点的唯一值数量及置信度分布。

## 输入格式

```json
{
  "events": [{
    "adversary": "APT29",
    "capability": "Cobalt Strike",
    "infrastructure": "185.220.101.42",
    "victim": "finance-server-01",
    "phase": "横向移动",
    "confidence": "high"
  }]
}
```

## 输出结构

```json
{
  "statistics": {"total_events": 15, "unique_adversaries": 2},
  "activity_threads": [{"adversary": "APT29", "event_count": 8}],
  "infrastructure_clusters": {"185.220.101.42": ["evt1", "evt5"]}
}
```

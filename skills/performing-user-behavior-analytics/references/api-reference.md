# API 参考：用户行为分析（UEBA）Agent

## 概述

使用 Elasticsearch 认证日志检测异常用户行为：通过 haversine 距离计算的不可能旅行、基于基线的非工作时间访问，以及综合风险评分。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| elasticsearch | >= 8.0 | Elasticsearch Python 客户端 |
| math | 标准库 | Haversine 距离计算 |

## 核心函数

### `build_user_baselines(es, index, days)`
从 30 天历史数据为每个用户建立行为基线：唯一 IP、国家、登录时间统计、每日平均值。
- **返回**：`dict[str, dict]` - 用户到基线的映射

### `detect_impossible_travel(es, index, hours)`
检测连续登录位置要求行进速度超过 900 km/h 且距离超过 500 km 的情况。
- **算法**：用户连续登录之间的 Haversine 距离/时间
- **返回**：`list[dict]` - 包含出发地/目的地、距离、速度的告警

### `detect_off_hours_access(es, baselines, index, hours)`
标记偏离用户平均登录时间 2 个标准差、在周末或凌晨 0 点至 6 点/晚上 10 点后的登录。
- **返回**：`list[dict]` - 包含用户、时间戳、登录时间、基线的告警

### `calculate_risk_scores(impossible_travel, off_hours, baselines)`
将异常聚合为综合风险评分：不可能旅行 +40，非工作时间 +20。
- **返回**：`list[tuple]` - 按降序排列的 (用户, {风险, 异常}) 列表

### `haversine(lat1, lon1, lat2, lon2)`
两个地理坐标之间的大圆距离（km）。
- **返回**：`float` - 距离（千米）

## Elasticsearch 索引要求

| 索引 | 必需字段 |
|-------|----------------|
| `logs-auth-*` | `user.name`、`source.ip`、`source.geo.location`、`@timestamp`、`event.outcome` |

## 风险评分权重

| 异常类型 | 分值 |
|--------------|--------|
| 不可能旅行 | +40 |
| 非工作时间访问 | +20 |
| 周末访问 | +20 |

## 使用方法

```bash
python agent.py https://elastic.corp.local:9200
```

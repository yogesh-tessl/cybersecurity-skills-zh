# 通过频率分析检测信标——API 参考

## 信标特征

| 特征 | 描述 |
|------|------|
| 规律的间隔 | 以固定时间周期建立连接 |
| 低抖动 | 间隔的方差小 |
| 持续性 | 持续数小时/天 |
| 一致的大小 | 相似的数据包大小 |

## 抖动计算

### 间隔的标准差
```python
import math
intervals = [t[i+1] - t[i] for i in range(len(t)-1)]
mean = sum(intervals) / len(intervals)
variance = sum((x - mean)**2 for x in intervals) / len(intervals)
jitter = math.sqrt(variance)
jitter_percent = (jitter / mean) * 100
```

### 抖动阈值
| 抖动百分比 | 置信度 | 可能原因 |
|-----------|--------|---------|
| < 5% | 高 | 自动化 C2 信标 |
| 5-15% | 中 | 可能是带睡眠抖动的 C2 |
| 15-30% | 低 | 可能是合法轮询 |
| > 30% | 无 | 可能是人工/随机行为 |

## Zeek conn.log 格式

### 字段
| 索引 | 名称 | 描述 |
|------|------|------|
| 0 | ts | Unix 时间戳 |
| 2 | id.orig_h | 源 IP |
| 3 | id.orig_p | 源端口 |
| 4 | id.resp_h | 目标 IP |
| 5 | id.resp_p | 目标端口 |
| 6 | proto | 协议 |
| 9 | orig_bytes | 发送字节数 |
| 10 | resp_bytes | 接收字节数 |

## RITA（Real Intelligence Threat Analytics）

### 分析 Zeek 日志
```bash
rita import /path/to/zeek/logs dataset_name
rita show-beacons dataset_name
```

### 输出列
| 列 | 描述 |
|----|------|
| Score | 信标概率（0-1） |
| Source | 源 IP |
| Destination | 目标 IP |
| Connections | 总连接数 |
| Avg Bytes | 平均数据传输量 |

## Splunk SPL——信标检测

```spl
index=network sourcetype=zeek:conn
| bin _time span=60s
| stats count by src_ip, dest_ip, dest_port, _time
| streamstats window=100 stdev(count) as jitter avg(count) as avg_count by src_ip, dest_ip
| where jitter/avg_count < 0.15
| stats count as beacon_count by src_ip, dest_ip, dest_port
| where beacon_count > 100
```

## Elastic SIEM——信标检测

```json
{
  "query": {
    "bool": {
      "must": [
        {"range": {"@timestamp": {"gte": "now-24h"}}},
        {"exists": {"field": "destination.ip"}}
      ]
    }
  },
  "aggs": {
    "by_flow": {
      "composite": {
        "sources": [
          {"src": {"terms": {"field": "source.ip"}}},
          {"dst": {"terms": {"field": "destination.ip"}}}
        ]
      }
    }
  }
}
```

## 常见 C2 信标间隔

| 框架 | 默认间隔 |
|------|---------|
| Cobalt Strike | 60 秒 |
| Metasploit | 5 秒 |
| Empire | 5 秒 |
| Covenant | 10 秒 |
| Sliver | 60 秒 |

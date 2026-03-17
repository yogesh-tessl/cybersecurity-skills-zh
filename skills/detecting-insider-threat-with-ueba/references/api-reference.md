# API 参考：使用 UEBA 检测内部威胁

## Elasticsearch 聚合查询

### 每用户每日活动基线
```json
{
  "aggs": {
    "users": {
      "terms": {"field": "user.name", "size": 5000},
      "aggs": {
        "daily_events": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day"}},
        "unique_hosts": {"cardinality": {"field": "host.name"}},
        "data_volume": {"sum": {"field": "bytes_transferred"}}
      }
    }
  }
}
```

### 异常检测（Z 分数 > 3）
```python
from elasticsearch import Elasticsearch
es = Elasticsearch(["https://localhost:9200"], api_key="base64key")
result = es.search(index="logs-*", body=query)
z_score = (current - baseline_avg) / baseline_std
```

## 内部威胁指标

| 指标 | 检测方法 | 严重程度 |
|------|---------|---------|
| 活动突增 | Z 分数 > 3 个标准差 | 高 |
| 数据外泄 | 流量 > 每日平均值 5 倍 | 严重 |
| 访问新主机 | 唯一主机数 > 基线 2 倍 | 高 |
| 非工作时间活动 | 06:00-22:00 之外登录 | 中 |
| 同组人员离群 | 活动量 > 同组平均 3 倍 | 中 |
| 权限提升 | 新分配管理员角色 | 严重 |
| 离职 + 下载 | HR 标记 + 大量数据传输 | 严重 |

## Elasticsearch Python 客户端

```bash
pip install elasticsearch>=8.0
```

| 方法 | 描述 |
|------|------|
| `es.search(index, body)` | 执行聚合查询 |
| `es.indices.get_alias("logs-*")` | 列出匹配的索引 |
| `es.count(index)` | 获取文档数量 |

## 风险评分模型

| 分值范围 | 风险级别 | 处置动作 |
|---------|---------|---------|
| 0 - 30 | 低 | 无需操作 |
| 31 - 60 | 中 | 持续监控 |
| 61 - 80 | 高 | SOC 调查 |
| 81 - 100 | 严重 | 立即响应 |

## MITRE ATT&CK 内部威胁技术

| 技术 | ID | UEBA 检测方法 |
|------|-----|--------------|
| 本地系统数据窃取 | T1005 | 文件服务器上的流量异常 |
| 经 Web 服务外泄 | T1567 | 云上传流量突增 |
| 账户操控 | T1098 | 异常权限变更 |
| 合法账户 | T1078 | 非工作时间或位置异常 |

### 参考资料

- Elasticsearch Python 客户端：https://elasticsearch-py.readthedocs.io/
- MITRE 内部威胁：https://attack.mitre.org/techniques/T1078/
- NIST SP 800-53 AC-2：https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-2/

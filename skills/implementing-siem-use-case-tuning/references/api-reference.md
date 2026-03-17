# SIEM 用例调优 API 参考

## Splunk Notable 事件导出

### 通过 SPL 导出 Notables
```spl
| inputlookup notable_events
| search status_label IN ("New", "In Progress", "Resolved")
| table rule_name, _time, status_label, src, dest, user, urgency
| rename status_label as disposition, _time as timestamp
| outputlookup alert_export.csv
```

### Splunk ES 关联搜索调优
```spl
# 测量 30 天内每条关联搜索的误报率
| inputlookup notable_events where earliest=-30d
| eval is_fp=if(status_label="Resolved" AND disposition="False Positive", 1, 0)
| stats count as total, sum(is_fp) as fp_count by rule_name
| eval fp_rate=round(fp_count/total, 4)
| sort -fp_rate
```

### 更新关联搜索阈值
```
POST /servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/{search_name}
Content-Type: application/x-www-form-urlencoded

search=<updated_spl_with_new_threshold>
```

## Elastic 检测规则调优

### 列出检测规则
```
GET /_security/detection_engine/rules/_find?per_page=100
Authorization: ApiKey <base64_api_key>
```

### 为规则添加例外
```json
POST /_security/detection_engine/rules/exceptions
{
  "rule_id": "rule-uuid",
  "name": "白名单扫描器 IP",
  "entries": [
    {
      "field": "source.ip",
      "operator": "is_one_of",
      "value": ["10.0.1.50", "10.0.1.51"],
      "type": "match_any"
    }
  ]
}
```

### 查询规则执行统计（Kibana）
```kql
event.kind: "signal" AND kibana.alert.rule.name: "Brute Force Detection"
| stats count by kibana.alert.workflow_status
```

## 告警调优指标

| 指标 | 公式 | 目标值 |
|------|------|--------|
| 误报率 | FP / (FP + TP) | < 30% |
| 精确率 | TP / (TP + FP) | > 70% |
| 告警转化事件比 | 事件数 / 总告警数 | > 20% |
| 平均分诊时间 | avg(triage_end - alert_time) | < 15 分钟 |

## CLI 用法

```bash
# 分析告警 CSV 导出文件
python agent.py --alert-csv notable_export.csv --output tuning.json

# 调整白名单候选的误报阈值
python agent.py --alert-csv alerts.csv --fp-threshold 0.9 --top-rules 10

# CSV 格式：rule_name,timestamp,disposition,source,user,severity
```

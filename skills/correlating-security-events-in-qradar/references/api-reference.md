# API 参考：QRadar SIEM

## QRadar REST API 基础

```
Base URL: https://<qradar_host>/api/
Auth Header: SEC: <api_token>
Content-Type: application/json
```

## AQL（Ariel Query Language）

```sql
-- 按告警搜索事件
SELECT DATEFORMAT(startTime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       sourceIP, destinationIP, username,
       QIDNAME(qid) AS event_name
FROM events
WHERE INOFFENSE(12345)
ORDER BY startTime ASC LIMIT 500

-- 暴力破解检测
SELECT sourceIP, COUNT(*) AS failures
FROM events
WHERE QIDNAME(qid) ILIKE '%Authentication Fail%'
  AND startTime > NOW() - 3600000
GROUP BY sourceIP HAVING COUNT(*) > 10

-- 跨源关联（事件 + 流量）
SELECT e.sourceIP, e.destinationIP, f.sourceBytes
FROM events e LEFT JOIN flows f
  ON e.sourceIP = f.sourceIP AND e.destinationIP = f.destinationIP
WHERE e.category = 'Authentication'
```

## 告警管理 API

```bash
# 列出开放告警
curl -s "https://qradar/api/siem/offenses?filter=status%3DOPEN" -H "SEC: $TOKEN"

# 获取告警详情
curl -s "https://qradar/api/siem/offenses/12345" -H "SEC: $TOKEN"

# 关闭告警
curl -X POST "https://qradar/api/siem/offenses/12345?closing_reason_id=1&status=CLOSED" \
  -H "SEC: $TOKEN"

# 为告警添加备注
curl -X POST "https://qradar/api/siem/offenses/12345/notes" \
  -H "SEC: $TOKEN" -H "Content-Type: application/json" \
  -d '{"note_text": "调查已完成"}'
```

## 参考数据 API

```bash
# 创建参考集
curl -X POST "https://qradar/api/reference_data/sets" \
  -H "SEC: $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Watchlist_IPs","element_type":"IP","timeout_type":"LAST_SEEN","time_to_live":"30 days"}'

# 向集合添加值
curl -X POST "https://qradar/api/reference_data/sets/Watchlist_IPs?value=10.0.5.100" \
  -H "SEC: $TOKEN"

# 获取集合内容
curl -s "https://qradar/api/reference_data/sets/Watchlist_IPs" -H "SEC: $TOKEN"
```

## AQL 函数

| 函数 | 说明 |
|------|------|
| `QIDNAME(qid)` | 将 QID 解析为事件名称 |
| `LOGSOURCENAME(id)` | 将日志源 ID 解析为名称 |
| `INOFFENSE(id)` | 过滤属于某告警的事件 |
| `DATEFORMAT(ts, fmt)` | 格式化时间戳 |
| `NOW()` | 当前时间（毫秒） |
| `CATEGORYNAME(cat)` | 将类别 ID 解析为名称 |

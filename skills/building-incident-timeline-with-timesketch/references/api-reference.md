# API 参考：使用 Timesketch 构建事件时间线

## 身份验证
```
POST /login/
Content-Type: application/x-www-form-urlencoded
Body: username=USER&password=PASS
```

## 素描（Sketch）端点
| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/api/v1/sketches/` | 列出所有素描 |
| POST | `/api/v1/sketches/` | 创建新素描 |
| GET | `/api/v1/sketches/{id}/` | 获取素描详情 |
| DELETE | `/api/v1/sketches/{id}/` | 删除素描 |

## 时间线上传
```
POST /api/v1/upload/
Content-Type: multipart/form-data
Fields: name, sketch_id, file (Plaso/CSV/JSONL)
```

## 事件搜索（Explore）
```
POST /api/v1/sketches/{id}/explore/
{
  "query": "source_short:EVT AND message:*logon*",
  "limit": 500,
  "fields": ["datetime", "timestamp_desc", "message", "source_short"],
  "filter": {
    "chips": [
      {"type": "datetime_range", "value": "2024-01-01T00:00:00,2024-01-31T23:59:59", "active": true}
    ]
  }
}
```

## 事件注释
```
POST /api/v1/sketches/{id}/event/annotate/
{
  "annotation": "suspicious,lateral-movement",
  "annotation_type": "tag",
  "events": {"event_id": "abc123"}
}
```

## 支持的时间线格式
| 格式 | 扩展名 | 描述 |
|--------|-----------|-------------|
| Plaso | `.plaso` | log2timeline 输出 |
| CSV | `.csv` | Timesketch CSV（datetime、message、timestamp_desc） |
| JSONL | `.jsonl` | 每行一个 JSON 事件 |

## 事件字段
| 字段 | 描述 |
|-------|-------------|
| `datetime` | 事件时间戳（ISO 8601） |
| `timestamp_desc` | 时间戳含义（例如 "Creation Time"） |
| `message` | 人类可读的事件描述 |
| `source_short` | 来源类型（EVT、FILE、LOG、REG） |
| `source_long` | 完整来源名称 |

## 分析器
```
POST /api/v1/sketches/{id}/analyzer/
{"analyzer_names": ["domain", "similarity_scorer", "tagger"]}
```

## Python 客户端
```python
from timesketch_api_client import config as ts_config
from timesketch_api_client import client as ts_client

ts = ts_client.TimesketchApi(host, username, password)
sketch = ts.get_sketch(sketch_id)
results = sketch.explore(query="*", return_fields="datetime,message")
```

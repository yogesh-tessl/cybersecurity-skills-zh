# API 参考：使用 MISP 收集威胁情报

## PyMISP 安装
```bash
pip install pymisp
```

## 客户端初始化
```python
from pymisp import PyMISP

misp = PyMISP(
    url="https://misp.example.org",
    key=os.environ["MISP_API_KEY"],
    ssl=True
)
```

## 事件搜索
```python
# 按标签搜索
events = misp.search("events", tags=["tlp:white", "type:OSINT"], pythonify=True)

# 按日期范围搜索
events = misp.search("events", date_from="2025-01-01", date_to="2025-01-31", pythonify=True)

# 仅搜索已发布事件
events = misp.search("events", published=True, limit=100, pythonify=True)
```

## 属性搜索
```python
# 按类型搜索
attrs = misp.search("attributes", type_attribute="ip-dst", to_ids=True, pythonify=True)

# 按事件搜索
attrs = misp.search("attributes", eventid=42, pythonify=True)

# 按值搜索
attrs = misp.search("attributes", value="198.51.100.42", pythonify=True)
```

## REST API（curl）
```bash
# 搜索事件
curl -X POST "https://misp/events/restSearch" \
  -H "Authorization: $KEY" \
  -H "Content-Type: application/json" \
  -d '{"tags":["tlp:white"],"limit":50}'

# 获取事件
curl -H "Authorization: $KEY" "https://misp/events/view/42"

# STIX 2 导出
curl -H "Authorization: $KEY" "https://misp/events/restSearch/stix2"
```

## 常见属性类型
| 类型 | 类别 | 示例 |
|------|------|------|
| ip-dst | 网络活动 | 198.51.100.42 |
| domain | 网络活动 | evil.example.com |
| url | 网络活动 | https://evil.com/mal |
| sha256 | 载荷投递 | a1b2c3... |
| md5 | 载荷投递 | d41d8c... |
| email-src | 载荷投递 | attacker@evil.com |
| filename | 载荷投递 | malware.exe |

## 推送管理
```python
# 列出推送
feeds = misp.feeds()

# 启用推送
misp.enable_feed(feed_id=1)

# 获取并缓存
misp.fetch_feed(feed_id=1)
misp.cache_feeds()
```

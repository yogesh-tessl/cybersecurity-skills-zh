# API 参考：使用 MISP 构建威胁情报（Threat Intelligence）Feed 聚合

## PyMISP Python 客户端

### 安装

```bash
pip install pymisp
```

### 客户端初始化

```python
from pymisp import PyMISP

misp = PyMISP(
    url="https://misp.example.org",
    key=os.environ.get("MISP_API_KEY", ""),
    ssl=True
)
```

### Feed 管理

```python
# 列出所有 Feed
feeds = misp.feeds()

# 启用 Feed
misp.enable_feed(feed_id=1)

# 获取 Feed 数据
misp.fetch_feed(feed_id=1)

# 本地缓存 Feed
misp.cache_feeds()

# 添加新 Feed
feed = misp.add_feed(
    name="Abuse.ch URLhaus",
    provider="abuse.ch",
    url="https://urlhaus.abuse.ch/downloads/csv_recent/",
    input_source="network",
    source_format="csv"
)
```

### 事件（Event）操作

```python
# 按标签搜索事件
events = misp.search(tags=["tlp:white", "type:OSINT"])

# 获取事件属性
event = misp.get_event(event_id=42)
for attr in event.Attribute:
    print(f"{attr.type}: {attr.value}")

# 向事件添加属性
misp.add_attribute(event_id=42, type="ip-dst", value="198.51.100.1")
```

### STIX/TAXII 导出

```bash
# 通过 REST 接口导出 STIX
curl -H "Authorization: $MISP_KEY" \
  "https://misp.example.org/events/restSearch/stix2"

# TAXII 集合
curl "https://misp.example.org/taxii2/collections"
```

## 常用 Feed 源

| Feed | URL | 格式 |
|------|-----|--------|
| Abuse.ch URLhaus | https://urlhaus.abuse.ch/downloads/csv_recent/ | CSV |
| Abuse.ch Feodo | https://feodotracker.abuse.ch/downloads/ipblocklist.csv | CSV |
| CIRCL OSINT | https://www.circl.lu/doc/misp/feed-osint/ | MISP |
| Botvrij.eu | https://www.botvrij.eu/data/feed-osint/ | MISP |
| PhishTank | https://data.phishtank.com/data/online-valid.json | JSON |

## Feed 配置字段

| 字段 | 描述 |
|-------|------------|
| name | 可读的 Feed 名称 |
| provider | 提供 Feed 的组织 |
| url | Feed URL 或本地路径 |
| input_source | "network" 或 "local" |
| source_format | "misp"、"csv"、"freetext"、"stix" |
| enabled | 布尔值，启用/禁用 Feed |
| distribution | 0=本组织, 1=社区, 2=已连接, 3=全部 |
| delta_merge | 仅导入新增/变更数据 |

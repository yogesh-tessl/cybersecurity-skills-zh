# API 参考：分析威胁情报推送

## taxii2-client

### 服务器发现

```python
from taxii2client.v21 import Server

server = Server("https://cti.example.com/taxii2/", user="u", password="p")
for api_root in server.api_roots:
    for col in api_root.collections:
        print(col.id, col.title)
```

### 从集合获取指标

```python
from taxii2client.v21 import Collection, as_pages

collection = Collection(
    "https://cti.example.com/taxii2/collections/abc123/",
    user="u", password="p"
)
for bundle in as_pages(collection.get_objects, per_request=100):
    for obj in bundle.get("objects", []):
        if obj["type"] == "indicator":
            print(obj["pattern"])
```

### 推送指标

```python
collection.add_objects(stix_bundle_json)
```

## stix2（Python 库）

### 创建指标

```python
from stix2 import Indicator

indicator = Indicator(
    name="恶意 IP",
    pattern="[ipv4-addr:value = '1.2.3.4']",
    pattern_type="stix",
    valid_from="2025-01-01T00:00:00Z",
    confidence=85,
)
```

### 创建 Bundle 并序列化

```python
from stix2 import Bundle
bundle = Bundle(objects=[indicator])
print(bundle.serialize(pretty=True))
```

### MemoryStore 查询

```python
from stix2 import MemoryStore, Filter
store = MemoryStore(stix_data=bundle)
results = store.query([Filter("type", "=", "indicator")])
```

## STIX 2.1 模式语法

| IOC 类型 | 模式 |
|----------|---------|
| IPv4 | `[ipv4-addr:value = '1.2.3.4']` |
| 域名 | `[domain-name:value = 'evil.com']` |
| SHA-256 | `[file:hashes.'SHA-256' = 'abc...']` |
| URL | `[url:value = 'http://evil.com/payload']` |
| 邮箱 | `[email-addr:value = 'phish@evil.com']` |

## TAXII 2.1 HTTP 端点

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/taxii2/` | GET | 服务器发现 |
| `/{api-root}/collections/` | GET | 列出集合 |
| `/{api-root}/collections/{id}/objects/` | GET | 获取 STIX 对象 |
| `/{api-root}/collections/{id}/objects/` | POST | 添加 STIX 对象 |

### 参考资料

- taxii2-client: https://pypi.org/project/taxii2-client/
- stix2 库: https://pypi.org/project/stix2/
- STIX 2.1 规范: https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
- TAXII 2.1 规范: https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html

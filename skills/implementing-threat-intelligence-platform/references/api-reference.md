# API 参考：MISP 威胁情报平台

## PyMISP 构造函数
```python
from pymisp import PyMISP, MISPEvent, MISPAttribute, MISPTag
misp = PyMISP(url, key, ssl=True, debug=False, proxies=None,
              cert=None, auth=None, tool='', timeout=None)
```

## 核心方法
```python
misp.add_event(event, pythonify=False, metadata=False)
misp.get_event(event_id, pythonify=False)
misp.update_event(event, pythonify=False)
misp.add_attribute(event_id, attribute, pythonify=False)
misp.update_attribute(attribute, pythonify=False)
misp.search(value=None, type_attribute=None, category=None,
            org=None, tags=None, pythonify=False)
misp.add_tag(tag, pythonify=False)
misp.get_stix_event(event_id)
```

## MISPEvent 对象
```python
event = MISPEvent()
event.info = "事件描述"
event.threat_level_id = 2  # 1=高, 2=中, 3=低, 4=未定义
event.distribution = 1     # 0=组织, 1=社区, 2=已连接, 3=全部
event.analysis = 0          # 0=初始, 1=进行中, 2=完成
event.add_attribute("ip-dst", "1.2.3.4", to_ids=True)
event.add_tag(tag)
```

## MISPAttribute 对象
```python
attr = MISPAttribute()
attr.type = "ip-dst"  # ip-dst, domain, url, sha256, md5, email-src
attr.value = "1.2.3.4"
attr.to_ids = True
attr.category = "网络活动"
attr.comment = "C2 服务器"
```

## Feed API
| Feed | 端点 | 方法 |
|------|----------|--------|
| URLhaus | `https://urlhaus-api.abuse.ch/api/v1/urls/recent/limit/N/` | POST |
| Feodo Tracker | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json` | GET |
| MalwareBazaar | `https://mb-api.abuse.ch/api/v1/` | POST (query=get_info) |

## VirusTotal v3 - IP 富化
```
GET /api/v3/ip_addresses/{ip}
Header: x-apikey: <key>
Response: data.attributes.last_analysis_stats.malicious
```

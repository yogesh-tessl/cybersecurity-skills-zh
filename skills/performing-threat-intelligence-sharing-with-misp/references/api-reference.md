# MISP / PyMISP API 参考

## 安装

```bash
pip install pymisp
```

## 连接配置

```python
from pymisp import PyMISP, MISPEvent, MISPAttribute

misp = PyMISP(
    url="https://misp.example.com",
    key="YOUR_API_KEY",
    ssl=True
)
```

## PyMISP 核心方法

| 方法 | 描述 |
|--------|-------------|
| `misp.add_event(event)` | 创建新事件 |
| `misp.update_event(event)` | 更新已有事件 |
| `misp.publish(event)` | 发布事件以供共享 |
| `misp.delete_event(event_id)` | 删除事件 |
| `misp.search(controller, value, type_attribute)` | 搜索事件/属性 |
| `misp.get_event(event_id)` | 获取单个事件 |
| `misp.add_tag(event, tag)` | 为事件添加标签 |
| `misp.search_index(published=True)` | 搜索事件索引 |

## 创建事件

```python
event = MISPEvent()
event.info = "APT 活动 - 钓鱼 IOC"
event.distribution = 1        # 0=本组织, 1=社区, 2=关联社区, 3=所有
event.threat_level_id = 2     # 1=高, 2=中, 3=低, 4=未定义
event.analysis = 0            # 0=初始, 1=进行中, 2=完成

event.add_attribute("ip-dst", "203.0.113.50", to_ids=True, comment="C2 服务器")
event.add_attribute("domain", "evil.example.com", to_ids=True)
event.add_attribute("sha256", "a1b2c3d4...", category="Payload delivery")
event.add_tag("tlp:amber")
event.add_tag("mitre-attack-pattern:T1566 - Phishing")

result = misp.add_event(event)
```

## 搜索情报

```python
# 按属性值搜索
results = misp.search(controller="attributes", value="203.0.113.50", type_attribute="ip-dst")

# 按日期范围搜索事件
results = misp.search(controller="events", date_from="2025-01-01", date_to="2025-12-31")

# 按标签搜索
results = misp.search(controller="events", tags=["tlp:white", "ransomware"])
```

## MISP 属性类型

| 类型 | 示例 | 分类 |
|------|---------|----------|
| `ip-dst` | `203.0.113.50` | 网络活动 |
| `domain` | `evil.example.com` | 网络活动 |
| `url` | `https://evil.com/payload` | 网络活动 |
| `sha256` | `a1b2c3...` | 有效载荷投递 |
| `md5` | `d41d8c...` | 有效载荷投递 |
| `email-src` | `attacker@evil.com` | 有效载荷投递 |
| `filename` | `malware.exe` | 有效载荷投递 |
| `regkey` | `HKLM\...\Run\evil` | 持久化机制 |

## 分发级别

- `0` - 仅限本组织
- `1` - 仅限本社区
- `2` - 关联社区
- `3` - 所有社区
- `4` - 共享组

## CLI 用法

```bash
python agent.py --input events.json --output report.json
python agent.py --input events.json --misp-url https://misp.example.com --api-key KEY
```

## 参考资料

- PyMISP 文档: https://pymisp.readthedocs.io/
- PyMISP GitHub: https://github.com/MISP/PyMISP
- MISP REST API: https://www.circl.lu/doc/misp/automation/

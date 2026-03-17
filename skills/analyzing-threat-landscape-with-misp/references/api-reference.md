# API 参考：MISP 威胁态势分析

## PyMISP 连接
```python
from pymisp import PyMISP
misp = PyMISP(url, api_key, ssl=True)
```

## 事件搜索
```python
events = misp.search(date_from="2025-01-01", pythonify=True)
```
| 参数 | 描述 |
|-----------|-------------|
| `date_from` | 开始日期（YYYY-MM-DD） |
| `date_to` | 结束日期 |
| `tags` | 按标签过滤 |
| `threat_level_id` | 1=高, 2=中, 3=低, 4=未定义 |
| `published` | True/False |
| `pythonify` | 返回 MISPEvent 对象 |

## 事件对象字段
| 字段 | 描述 |
|-------|-------------|
| `id` | 事件 ID |
| `date` | 事件日期 |
| `threat_level_id` | 1-4 严重级别 |
| `analysis` | 0=初始, 1=进行中, 2=已完成 |
| `info` | 事件描述 |
| `Attribute` | IOC 属性列表 |
| `Tag` | 标签列表 |
| `Orgc` | 贡献组织 |

## 属性类型
| 类型 | 示例 |
|------|---------|
| `ip-dst` | 目标 IP 地址 |
| `ip-src` | 源 IP 地址 |
| `domain` | 域名 |
| `hostname` | FQDN |
| `url` | 完整 URL |
| `md5` / `sha1` / `sha256` | 文件哈希 |
| `email-src` | 发件人邮件 |
| `filename` | 恶意文件名 |
| `mutex` | 互斥体名称 |
| `regkey` | 注册表键 |

## Galaxy 标签前缀
| 前缀 | 内容 |
|--------|---------|
| `misp-galaxy:mitre-attack-pattern=` | MITRE ATT&CK 技术 |
| `misp-galaxy:threat-actor=` | 威胁行为者组织 |
| `misp-galaxy:malpedia=` | 恶意软件家族 |
| `misp-galaxy:sector=` | 目标行业 |
| `misp-galaxy:country=` | 目标国家 |

## 统计 API
```python
misp.get_community_id()
misp.user_statistics()
misp.attributes_statistics(context="type")
misp.attributes_statistics(context="category")
misp.tags_statistics()
```

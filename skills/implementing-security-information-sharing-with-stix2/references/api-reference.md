# API 参考：使用 STIX 2.1 进行安全信息共享

## stix2 Python 库
```bash
pip install stix2 taxii2-client
```

### 创建对象
```python
from stix2 import Indicator, Malware, Relationship, Bundle, Identity

identity = Identity(name="My SOC", identity_class="organization")

indicator = Indicator(
    name="恶意 IP",
    pattern="[ipv4-addr:value = '198.51.100.42']",
    pattern_type="stix",
    valid_from="2025-01-01T00:00:00Z",
    created_by_ref=identity.id,
)

malware = Malware(name="EvilRAT", malware_types=["trojan"], is_family=True)

rel = Relationship(source_ref=indicator.id, target_ref=malware.id,
                   relationship_type="indicates")

bundle = Bundle(objects=[identity, indicator, malware, rel])
print(bundle.serialize(pretty=True))
```

### 验证与解析
```python
import stix2

parsed = stix2.parse(json_string, allow_custom=True)
print(parsed.type, len(parsed.objects))
```

## STIX 2.1 对象类型
| 类型 | 描述 |
|------|------------|
| indicator | 带 STIX 模式的 IOC |
| malware | 恶意软件家族/样本 |
| campaign | 命名的威胁活动 |
| threat-actor | 威胁组织 |
| attack-pattern | TTP（ATT&CK 技术） |
| relationship | 对象之间的链接 |
| sighting | 指标的观测记录 |
| identity | 组织/个人 |

## TAXII 2.1 发布
```python
from taxii2client.v21 import Collection

collection = Collection(
    "https://taxii.server.com/taxii2/collections/abc-123/",
    user="api_user", password="api_pass"
)
collection.add_objects(bundle.serialize())
```

## TLP 标记定义
| TLP | stix2 常量 |
|-----|---------------|
| TLP:CLEAR | stix2.TLP_WHITE |
| TLP:GREEN | stix2.TLP_GREEN |
| TLP:AMBER | stix2.TLP_AMBER |
| TLP:RED | stix2.TLP_RED |

## STIX 模式示例
| 类型 | 模式 |
|------|---------|
| IPv4 | `[ipv4-addr:value = '1.2.3.4']` |
| 域名 | `[domain-name:value = 'evil.com']` |
| SHA-256 | `[file:hashes.'SHA-256' = 'abc...']` |
| URL | `[url:value = 'https://evil.com/mal']` |
| 电子邮件 | `[email-addr:value = 'bad@evil.com']` |

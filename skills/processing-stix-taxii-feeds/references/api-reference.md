# API 参考：STIX/TAXII 情报源处理代理

## 概述

发现 TAXII 2.1 服务器，分页获取 STIX 2.1 包，按类型解析和验证对象，从指标模式中提取 IOC，并构建关系图。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| taxii2-client | >= 2.3 | TAXII 2.1 服务器发现和集合获取 |
| stix2 | >= 3.0 | STIX 2.1 对象解析和验证 |

## 核心函数

### `discover_server(taxii_url, user, password)`
发现 TAXII 服务器 API 根及其集合。
- **返回值**：包含 `api_roots`（含集合元数据）的 `dict`

### `fetch_collection(taxii_url, collection_id, user, password, added_after, limit)`
通过 `as_pages` 分页获取集合中的所有 STIX 对象。
- **参数**：`added_after`（str）- ISO 时间戳，用于增量获取
- **返回值**：包含 `total_objects` 和 `objects` 列表的 `dict`

### `parse_stix_bundle(bundle_data)`
解析和分类 STIX 对象：indicators、malware、threat-actors、attack-patterns、campaigns、relationships、identities。
- **返回值**：包含 `categories` 和 `parse_errors` 的 `dict`

### `extract_iocs(parsed_bundle)`
使用正则表达式从 STIX 指标模式中提取可操作的 IOC。
- **IOC 类型**：IPv4、IPv6、域名、URL、MD5、SHA-1、SHA-256、电子邮件
- **返回值**：`dict[str, list[str]]` - 去重后的 IOC 列表

### `build_relationship_graph(parsed_bundle)`
将 STIX 关系对象映射为 源 -> [{关系类型, 目标}] 的图结构。
- **返回值**：`dict[str, list[dict]]`

## 处理的 STIX 对象类型

| 类型 | 提取字段 |
|------|-----------------|
| indicator | id, name, pattern, pattern_type, valid_from, labels |
| malware | id, name, is_family, malware_types |
| threat-actor | id, name, threat_actor_types, aliases |
| attack-pattern | id, name, external_references（ATT&CK ID） |
| campaign | id, name, first_seen |
| relationship | id, relationship_type, source_ref, target_ref |

## 环境变量

| 变量 | 是否必需 | 描述 |
|----------|----------|-------------|
| `TAXII_USER` | 否 | TAXII 服务器用户名 |
| `TAXII_PASSWORD` | 否 | TAXII 服务器密码 |

## 用法

```bash
python agent.py https://cti.example.com/taxii/
```

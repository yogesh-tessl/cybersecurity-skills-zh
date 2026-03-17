# API 参考：威胁行为者画像代理

## 概述

使用 stix2 MemoryStore 从 MITRE ATT&CK STIX 数据构建威胁行为者画像。查询入侵集合对象以获取 TTP、软件和关系，支持组织比较和战术映射。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| stix2 | >= 3.0 | STIX 2.1 对象存储和过滤 |
| requests | >= 2.28 | 下载 ATT&CK STIX 数据 |

## 数据来源

MITRE ATT&CK Enterprise STIX 包，来源：`https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json`。本地缓存于 `/tmp/enterprise-attack.json`。

## 核心函数

### `load_attack_data(cache_path)`
从缓存下载并将 ATT&CK STIX 数据加载到 stix2 MemoryStore。
- **返回值**：`MemoryStore` 实例

### `list_threat_groups(src)`
列出所有入侵集合对象，包含名称、别名和描述。
- **返回值**：按名称排序的 `list[dict]`

### `get_group_profile(src, group_name)`
完整画像：描述、别名、含 ATT&CK ID 的技术、软件（恶意软件/工具）、外部引用。
- **搜索**：精确匹配名称，然后模糊匹配名称和别名
- **返回值**：包含技术、软件、引用的 `dict`

### `get_group_techniques_by_tactic(src, group_name)`
按 ATT&CK 战术（杀伤链阶段）组织某组织的技术。
- **返回值**：战术映射到技术列表的 `dict`

### `compare_groups(src, group_names)`
比较多个组织：共享技术、技术数量、软件数量。
- **返回值**：包含 `shared_techniques` 和每组统计信息的 `dict`

## 查询的 STIX 对象类型

| 类型 | ATT&CK 概念 |
|------|----------------|
| intrusion-set | 威胁行为者组织 |
| attack-pattern | ATT&CK 技术 |
| malware | 恶意软件家族 |
| tool | 攻击者使用的合法工具 |
| relationship | 组织、技术、软件之间的关联 |

## 用法

```bash
python agent.py APT29
python agent.py "Lazarus Group"
```

## 输出字段示例

```json
{
  "name": "APT29",
  "aliases": ["NOBELIUM", "Cozy Bear", "The Dukes"],
  "techniques": [{"name": "Phishing", "technique_id": "T1566"}],
  "software": [{"name": "Cobalt Strike", "type": "tool"}]
}
```

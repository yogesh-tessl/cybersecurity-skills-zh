# 使用 MITRE Navigator 分析威胁行为者 TTP — API 参考

## attackcti Python 库

| 方法 | 描述 |
|--------|-------------|
| `attack_client()` | 初始化 ATT&CK 数据的 STIX/TAXII 客户端 |
| `client.get_groups()` | 从 ATT&CK 获取所有威胁组织 |
| `client.get_techniques()` | 从 ATT&CK 获取所有技术 |
| `client.get_techniques_used_by_group(group)` | 获取与特定组织关联的技术 |
| `client.get_software()` | 从 ATT&CK 获取所有软件/工具 |
| `client.get_software_used_by_group(group)` | 获取特定组织使用的软件 |
| `client.get_mitigations()` | 从 ATT&CK 获取所有缓解措施 |
| `client.get_data_sources()` | 从 ATT&CK 获取所有数据源 |

## STIX 2.1 组织对象字段

| 字段 | 描述 |
|-------|-------------|
| `id` | STIX 对象 ID（如 `intrusion-set--abc123`） |
| `name` | 组织名称（如 APT29） |
| `aliases` | 组织的其他名称 |
| `description` | 组织描述和背景 |
| `external_references` | 引用列表，包含 ATT&CK ID |
| `created` | 对象创建时间戳 |
| `modified` | 最后修改时间戳 |

## STIX 2.1 技术对象字段

| 字段 | 描述 |
|-------|-------------|
| `name` | 技术名称（如 鱼叉式钓鱼附件） |
| `external_references[].external_id` | ATT&CK 技术 ID（如 T1566.001） |
| `x_mitre_platforms` | 目标平台（Windows、Linux、macOS） |
| `kill_chain_phases` | Kill Chain 中关联的战术 |
| `x_mitre_detection` | 技术的检测指导 |
| `x_mitre_is_subtechnique` | 是否为子技术 |

## ATT&CK Navigator 层 JSON 架构

| 字段 | 类型 | 描述 |
|-------|------|-------------|
| `name` | string | 层显示名称 |
| `versions.attack` | string | ATT&CK 版本（如 "15"） |
| `versions.navigator` | string | Navigator 版本（如 "5.0"） |
| `versions.layer` | string | 层格式版本（如 "4.5"） |
| `domain` | string | `enterprise-attack`、`mobile-attack` 或 `ics-attack` |
| `techniques[].techniqueID` | string | ATT&CK 技术 ID |
| `techniques[].score` | integer | 用于着色的数值分数（0-100） |
| `techniques[].color` | string | 十六进制颜色覆盖（如 `#ff6666`） |
| `techniques[].comment` | string | 技术注释文本 |
| `techniques[].enabled` | boolean | 是否启用技术单元格 |
| `gradient.colors` | array | 从最小值到最大值的颜色渐变 |
| `gradient.minValue` | integer | 最小分数值 |
| `gradient.maxValue` | integer | 最大分数值 |
| `filters.platforms` | array | 矩阵中显示的平台 |
| `legendItems[].label` | string | 图例条目标签 |
| `legendItems[].color` | string | 图例条目颜色 |

## CLI 用法

```bash
# 列出所有 ATT&CK 威胁组织
python agent.py --list-groups

# 分析特定组织
python agent.py --group "APT29"

# 生成 Navigator 层文件
python agent.py --group "APT29" --layer-output apt29_layer.json

# 比较多个组织
python agent.py --compare "APT29" "APT28" "Lazarus Group"

# 将完整报告保存为 JSON
python agent.py --group "APT29" --layer-output apt29.json --output report.json
```

## 外部参考

- [ATT&CK Navigator GitHub](https://github.com/mitre-attack/attack-navigator)
- [attackcti 文档](https://attackcti.readthedocs.io/)
- [MITRE ATT&CK 组织](https://attack.mitre.org/groups/)
- [STIX 2.1 规范](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)

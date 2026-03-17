# API 参考：行业威胁态势评估

## attackcti 库（MITRE ATT&CK Python 客户端）

| 方法 | 描述 |
|--------|-------------|
| `attack_client()` | 初始化 ATT&CK STIX 客户端 |
| `client.get_groups()` | 获取所有威胁组织 |
| `client.get_techniques_used_by_group(group_id)` | 获取某组织使用的技术 |
| `client.get_techniques()` | 获取所有技术 |
| `client.get_mitigations()` | 获取所有缓解措施 |
| `client.get_software()` | 获取所有工具/恶意软件 |

## 组织对象字段

| 字段 | 描述 |
|-------|-------------|
| `name` | 组织主名称 |
| `aliases` | 组织别名列表 |
| `description` | 组织概述 |
| `external_references` | ATT&CK ID、相关 URL |
| `created` | 首次记录日期 |

## 行业 ISAC

| ISAC | 行业 | URL |
|------|--------|-----|
| FS-ISAC | 金融服务 | https://www.fsisac.com/ |
| H-ISAC | 医疗 | https://h-isac.org/ |
| E-ISAC | 能源 | https://www.eisac.com/ |
| IT-ISAC | 技术 | https://www.it-isac.org/ |
| MS-ISAC | 州/地方政府 | https://www.cisecurity.org/ms-isac |

## 行业威胁报告

| 报告 | 发布方 | URL |
|--------|-----------|-----|
| Verizon DBIR | Verizon | https://www.verizon.com/business/resources/reports/dbir/ |
| Global Threat Report | CrowdStrike | https://www.crowdstrike.com/global-threat-report/ |
| M-Trends | Mandiant | https://www.mandiant.com/m-trends |
| X-Force Threat Index | IBM | https://www.ibm.com/reports/threat-intelligence |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `attackcti` | >=0.4 | 查询 MITRE ATT&CK STIX 数据 |
| `collections` | stdlib | 技术频率统计 |
| `json` | stdlib | 报告生成 |

## 参考资料

- MITRE ATT&CK Groups: https://attack.mitre.org/groups/
- attackcti PyPI: https://pypi.org/project/attackcti/
- ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- STIX/TAXII: https://oasis-open.github.io/cti-documentation/

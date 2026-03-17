# API 参考：映射 MITRE ATT&CK 技术

## mitreattack-python 库

| 方法 | 描述 |
|--------|-------------|
| `MitreAttackData(stix_filepath=path)` | 从文件加载 ATT&CK STIX 2.0 数据包 |
| `get_techniques(remove_revoked_deprecated=False)` | 返回 `list[AttackPattern]` STIX 对象 |
| `get_groups(remove_revoked_deprecated=False)` | 返回 `list[IntrusionSet]` STIX 对象 |
| `get_techniques_used_by_group(group_stix_id)` | 返回 `list[dict]`，`t["object"]` 为 AttackPattern |
| `get_attack_id(stix_id=id)` | 将 STIX ID 解析为 ATT&CK ID（例如 T1059） |
| `get_mitigations(remove_revoked_deprecated=False)` | 返回 `list[CourseOfAction]` |
| `get_software(remove_revoked_deprecated=False)` | 返回 `list[Malware or Tool]` |

## ATT&CK Navigator API（层格式）

| 字段 | 类型 | 描述 |
|-------|------|-------------|
| `techniques[].techniqueID` | string | ATT&CK 技术 ID（例如 T1059） |
| `techniques[].score` | number | 覆盖评分（0=缺口，1=已检测） |
| `techniques[].color` | string | 热图可视化的十六进制颜色 |
| `domain` | string | ATT&CK 域：enterprise-attack、mobile-attack、ics-attack |

## MITRE ATT&CK TAXII 服务器

| 端点 | 描述 |
|----------|-------------|
| `cti-taxii.mitre.org/stix/collections/` | 列出可用 STIX 集合 |
| `cti-taxii.mitre.org/stix/collections/{id}/objects/` | 下载 STIX 对象 |

## Sigma 规则（检测工程）

| 字段 | 描述 |
|-------|-------------|
| `tags` | ATT&CK 映射（例如 `attack.t1059.001`） |
| `logsource.product` | 目标日志来源（windows、linux、aws） |
| `detection` | 带条件的搜索逻辑 |

## 关键库

- **mitreattack-python** (`pip install mitreattack-python`)：MITRE ATT&CK 官方 Python 库
- **stix2**：解析和创建 STIX 2.1 对象
- **taxii2-client**：从 TAXII 服务器下载 ATT&CK 数据
- **pySigma**：解析和转换 Sigma 检测规则

## 配置

| 变量 | 描述 |
|----------|-------------|
| `ATTACK_STIX_PATH` | 本地 enterprise-attack.json STIX 包路径 |
| `NAVIGATOR_URL` | ATT&CK Navigator 实例 URL |

## 数据来源

| 来源 | URL | 描述 |
|--------|-----|-------------|
| ATT&CK STIX | `github.com/mitre/cti` | 官方 STIX 包 |
| ATT&CK Navigator | `github.com/mitre-attack/attack-navigator` | 层可视化工具 |
| Sigma 规则 | `github.com/SigmaHQ/sigma` | 社区检测规则 |

## 参考资料

- [MITRE ATT&CK](https://attack.mitre.org/)
- [mitreattack-python 文档](https://mitreattack-python.readthedocs.io/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [D3FEND](https://d3fend.mitre.org/)

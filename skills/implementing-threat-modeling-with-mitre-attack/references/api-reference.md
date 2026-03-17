# API 参考：使用 MITRE ATT&CK 实施威胁建模

## 依赖库

### attackcti（MITRE ATT&CK CTI）
- **安装**：`pip install attackcti`
- **文档**：https://attackcti.readthedocs.io/
- `attack_client()` -- 初始化 ATT&CK 客户端
- `get_groups()` -- 所有威胁行为者组织
- `get_techniques()` -- 所有技术（Enterprise、Mobile、ICS）
- `get_techniques_used_by_group(group)` -- 每个组织使用的技术
- `get_mitigations()` -- 防御缓解措施
- `get_software()` -- 恶意软件和工具目录

### mitreattack-python
- **安装**：`pip install mitreattack-python`
- **文档**：https://mitreattack-python.readthedocs.io/
- `MitreAttackData(stix_filepath)` -- 加载 STIX bundle
- `get_groups_using_technique(technique_stix_id)` -- 使用某技术的组织
- `get_datacomponents_detecting_technique()` -- 检测数据源

## ATT&CK Navigator 层格式

| 字段 | 说明 |
|------|------|
| `name` | 层显示名称 |
| `domain` | `enterprise-attack`、`mobile-attack`、`ics-attack` |
| `techniques[]` | 技术注释列表 |
| `techniques[].techniqueID` | ATT&CK ID（如 T1059） |
| `techniques[].score` | 热力图的数值分数 |
| `techniques[].color` | 十六进制颜色覆盖 |
| `gradient` | 色阶定义 |

## 威胁建模工作流
1. 识别行业相关威胁行为者
2. 将行为者 TTP 映射到 ATT&CK 技术
3. 评估当前检测覆盖率
4. 识别覆盖缺口
5. 优先防御投资
6. 导出 Navigator 层进行可视化

## 行业威胁行为者映射
- 金融：APT38、FIN7、Carbanak、Lazarus Group
- 医疗：APT41、FIN12、Wizard Spider
- 政府：APT28、APT29、Turla、Sandworm
- 科技：APT41、APT10、Hafnium
- 能源：Sandworm、Dragonfly、APT33

## 优先级评分
- **严重（CRITICAL）**：3+ 相关威胁行为者使用的技术
- **高（HIGH）**：2 个相关威胁行为者使用的技术
- **中（MEDIUM）**：1 个相关威胁行为者使用的技术

## 外部参考
- ATT&CK 组织：https://attack.mitre.org/groups/
- ATT&CK Navigator：https://mitre-attack.github.io/attack-navigator/
- CTID 中心：https://ctid.mitre-engenuity.org/
- ATT&CK STIX 数据：https://github.com/mitre/cti
- 威胁建模宣言：https://www.threatmodelingmanifesto.org/

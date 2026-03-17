# API 参考：红队演练 Agent

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 下载 MITRE ATT&CK STIX 数据 |

## CLI 用法

```bash
python scripts/agent.py \
  --actor "APT29" \
  --target "Retail Corp" \
  --objectives "Access POS data" "Exfiltrate cardholder data" \
  --output redteam_plan.json
```

## 函数

### `load_attack_techniques(cache_file) -> dict`
从 GitHub（`mitre/cti`）下载或加载缓存的 MITRE ATT&CK 企业版 STIX 数据包。

### `get_actor_techniques(attack_data, actor_name) -> list`
按名称解析入侵集合（intrusion-set），跟随 `uses` 关系收集 `attack-pattern` 对象。返回 `{id, name, tactic}` 列表。

### `build_operation_plan(actor_name, target, objectives, attack_data) -> RedTeamOperation`
基于被仿真对手的已知 TTP 创建完整行动计划，包含技术列表映射。

### `log_technique_execution(op, technique_id, detected, notes)`
将技术状态更新为 `executed`，记录检测布尔值和时间戳。

### `generate_detection_gap_report(op) -> dict`
对比已执行与已检测技术，输出检测率和遗漏技术建议。

## 数据类

### `TechniqueExecution`
- `technique_id`、`technique_name`、`tactic`、`timestamp`、`status`、`detected`、`detection_time`、`notes`

### `RedTeamOperation`
- `operation_name`、`target_org`、`emulated_actor`、`start_date`、`objectives`、`techniques`

## MITRE ATT&CK 数据源

- URL：`https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json`
- 格式：包含 `intrusion-set`、`attack-pattern` 和 `relationship` 对象的 STIX 2.0 数据包
- 首次下载后本地缓存为 `attack_enterprise.json`

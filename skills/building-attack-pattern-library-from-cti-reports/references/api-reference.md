# API 参考：从 CTI 报告构建攻击模式（Attack Pattern）库

## 技术提取模式（Technique Extraction Patterns）

| 技术（Technique） | 正则表达式模式（Regex Pattern） |
|-----------|--------------|
| T1566.001 | `spearphish.*attach` |
| T1059.001 | `powershell`, `invoke-expression` |
| T1053.005 | `scheduled task`, `schtasks` |
| T1547.001 | `registry run key`, `CurrentVersion\\Run` |
| T1003.001 | `lsass`, `credential dump`, `mimikatz` |
| T1486 | `ransomware encrypt` |
| T1048 | `exfiltration`, `data theft` |

## 失陷指标（IOC）提取正则

| IOC 类型 | 模式 |
|----------|---------|
| IPv4 | `\b(?:\d{1,3}\.){3}\d{1,3}\b` |
| 域名 | `[a-zA-Z0-9-]+\.(?:com\|net\|org)` |
| MD5 | `[a-fA-F0-9]{32}` |
| SHA-256 | `[a-fA-F0-9]{64}` |
| 去毒 URL（Defanged URL） | `hxxps?://[^\s]+` |
| 显式技术编号 | `T\d{4}(?:\.\d{3})?` |

## STIX 攻击模式对象

```json
{
  "type": "attack-pattern",
  "name": "Spearphishing Attachment",
  "external_references": [
    {"source_name": "mitre-attack", "external_id": "T1566.001"}
  ],
  "kill_chain_phases": [
    {"phase_name": "initial-access"}
  ]
}
```

## 库输出结构

| 字段 | 描述 |
|-------|-------------|
| `technique_frequency` | 各技术在所有报告中出现的次数统计 |
| `technique_report_map` | 每种技术对应哪些报告提及 |
| `total_unique_techniques` | 发现的不重复技术总数 |

## MITRE ATT&CK STIX 数据

```
https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
```

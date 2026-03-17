# API 参考：使用 MITRE ATT&CK 分析威胁行为者 TTP

## ATT&CK STIX 数据

### 下载
```bash
curl -o enterprise-attack.json   https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
```

### STIX 对象类型
| 类型 | 描述 |
|------|-------------|
| `attack-pattern` | 技术和子技术 |
| `intrusion-set` | 威胁行为者组织 |
| `relationship` | 关系链接（组织"使用"技术） |
| `malware` | 恶意软件家族 |
| `tool` | 被滥用的合法工具 |

## mitreattack-python

### 安装
```bash
pip install mitreattack-python
```

### 查询技术
```python
from mitreattack.stix20 import MitreAttackData
attack = MitreAttackData("enterprise-attack.json")

# 获取所有技术
techniques = attack.get_techniques()

# 获取组织使用的技术
group = attack.get_group_by_alias("APT29")
techs = attack.get_techniques_used_by_group(group.id)
```

### 获取技术缓解措施
```python
mitigations = attack.get_mitigations_mitigating_technique(technique.id)
for m in mitigations:
    print(m.name, m.description)
```

## ATT&CK Navigator 层格式

### 技术条目
```json
{
  "techniqueID": "T1566.001",
  "tactic": "initial-access",
  "color": "#ff6666",
  "score": 100,
  "comment": "鱼叉式钓鱼附件",
  "enabled": true
}
```

## ATT&CK 战术 ID

| 战术 | ID |
|--------|----|
| 侦察 | TA0043 |
| 资源开发 | TA0042 |
| 初始访问 | TA0001 |
| 执行 | TA0002 |
| 持久化 | TA0003 |
| 权限提升 | TA0004 |
| 防御规避 | TA0005 |
| 凭据访问 | TA0006 |
| 发现 | TA0007 |
| 横向移动 | TA0008 |
| 收集 | TA0009 |
| 命令与控制 | TA0011 |
| 数据泄露 | TA0010 |
| 影响 | TA0040 |

## TAXII 服务器访问
```python
from stix2 import TAXIICollectionSource, Filter
from taxii2client.v20 import Collection

collection = Collection(
    "https://cti-taxii.mitre.org/stix/collections/95ecc380-afe9-11e4-9b6c-751b66dd541e/"
)
src = TAXIICollectionSource(collection)
groups = src.query([Filter("type", "=", "intrusion-set")])
```

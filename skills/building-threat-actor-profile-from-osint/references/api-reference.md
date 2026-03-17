# API 参考：基于 OSINT 的威胁行为者（Threat Actor）画像

## MITRE ATT&CK STIX 数据

```bash
curl -o enterprise-attack.json \
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
```

### STIX 对象类型

| 类型 | 描述 |
|------|-------------|
| `intrusion-set` | 威胁行为者组织 |
| `attack-pattern` | 技术/子技术 |
| `malware` | 恶意软件家族 |
| `tool` | 被滥用的合法工具 |
| `relationship` | 关联关系（组织"uses"技术） |

## AlienVault OTX API

```
GET https://otx.alienvault.com/api/v1/pulses/search?q={group_name}&limit=10
X-OTX-API-KEY: $OTX_API_KEY
```

### OTX Pulse 字段

| 字段 | 描述 |
|-------|-------------|
| `name` | Pulse 标题 |
| `created` | 发布日期 |
| `tags` | 主题标签 |
| `indicators` | IOC（IP、域名、哈希） |

## MITRE ATT&CK Navigator 层（Layer）

```json
{
  "name": "APT29 技术",
  "versions": {"attack": "14", "navigator": "4.9"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1566.001", "score": 100, "color": "#ff6666"}
  ]
}
```

## ATT&CK 战术（Tactic）ID

| 战术 | ID |
|--------|-----|
| 初始访问（Initial Access） | TA0001 |
| 执行（Execution） | TA0002 |
| 持久化（Persistence） | TA0003 |
| 权限提升（Privilege Escalation） | TA0004 |
| 防御规避（Defense Evasion） | TA0005 |
| 凭据访问（Credential Access） | TA0006 |
| 发现（Discovery） | TA0007 |
| 横向移动（Lateral Movement） | TA0008 |
| 采集（Collection） | TA0009 |
| 数据外泄（Exfiltration） | TA0010 |
| 命令与控制（Command and Control） | TA0011 |
| 影响（Impact） | TA0040 |

## MALPEDIA API

```
GET https://malpedia.caad.fkie.fraunhofer.de/api/list/actors
Authorization: apitoken $MALPEDIA_API_KEY
```

## 威胁行为者画像字段

| 字段 | 数据来源 |
|-------|--------|
| 别名（Aliases） | ATT&CK intrusion-set |
| TTP | ATT&CK 关联关系 |
| 恶意软件 | ATT&CK malware 对象 |
| IOC | OTX pulse 指标 |
| 报告 | OTX、MITRE 外部引用 |

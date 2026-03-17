# API 参考：实施 MITRE ATT&CK 覆盖率映射

## ATT&CK Enterprise STIX 数据

```bash
# 下载最新 ATT&CK STIX 数据包
curl -sL "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json" -o attack.json
```

## ATT&CK Navigator 层格式

```json
{
  "name": "Detection Coverage",
  "domain": "enterprise-attack",
  "versions": {"attack": "14", "navigator": "4.9.1"},
  "techniques": [
    {"techniqueID": "T1566", "score": 3, "color": "#80b1d3"}
  ]
}
```

## ATT&CK 战术（Enterprise）

| ID | 战术 | 示例技术 |
|----|------|----------|
| TA0001 | Initial Access（初始访问） | T1566 Phishing（钓鱼） |
| TA0002 | Execution（执行） | T1059 Command Interpreter（命令解释器） |
| TA0003 | Persistence（持久化） | T1053 Scheduled Task（计划任务） |
| TA0004 | Privilege Escalation（权限提升） | T1078 Valid Accounts（有效账户） |
| TA0005 | Defense Evasion（防御规避） | T1027 Obfuscation（混淆） |
| TA0006 | Credential Access（凭据访问） | T1003 OS Credential Dumping（OS 凭据转储） |
| TA0008 | Lateral Movement（横向移动） | T1021 Remote Services（远程服务） |
| TA0011 | Command and Control（命令与控制） | T1071 Application Layer Protocol（应用层协议） |

## 覆盖率评分

| 分数 | 含义 | 颜色 |
|------|------|------|
| 0 | 无检测 | 白色 |
| 1 | 单条规则 | 黄色 |
| 2 | 多条规则 | 绿色 |
| 3 | 良好覆盖 | 蓝色 |
| 4+ | 优秀 | 红色 |

### 参考资料

- MITRE ATT&CK: https://attack.mitre.org/
- ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- ATT&CK STIX Data: https://github.com/mitre/cti

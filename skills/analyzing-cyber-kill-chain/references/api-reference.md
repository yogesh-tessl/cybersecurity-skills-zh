# API 参考：Cyber Kill Chain 分析工具

## Lockheed Martin Cyber Kill Chain 阶段

| 阶段 | 名称 | MITRE ATT&CK 战术 |
|-------|------|---------------------|
| 1 | 侦察（Reconnaissance） | TA0043 侦察 |
| 2 | 武器化（Weaponization） | TA0042 资源开发 |
| 3 | 投递（Delivery） | TA0001 初始访问 |
| 4 | 漏洞利用（Exploitation） | TA0002 执行 |
| 5 | 安装（Installation） | TA0003 持久化，TA0004 权限提升 |
| 6 | 命令与控制（Command & Control） | TA0011 命令与控制 |
| 7 | 目标行动（Actions on Objectives） | TA0010 数据外泄，TA0040 影响 |

## 行动方案（COA）矩阵

| COA | 描述 |
|-----|-------------|
| 检测（Detect） | 对对手活动发出告警 |
| 拒止（Deny） | 阻止阶段完成 |
| 干扰（Disrupt） | 在阶段中途中断对手 |
| 降级（Degrade） | 降低对手有效性 |
| 欺骗（Deceive） | 通过欺骗手段暴露活动 |
| 摧毁（Destroy） | 中和对手基础设施 |

## MITRE ATT&CK Navigator

### JSON 层格式
```json
{
  "name": "Kill Chain Coverage",
  "versions": {"navigator": "4.8", "layer": "4.4", "attack": "13"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1566", "color": "#ff6666", "comment": "Phase 3: Delivery"}
  ]
}
```

### CLI 用法
```bash
# 通过 ATT&CK Navigator API 导出层
curl -X POST https://mitre-attack.github.io/attack-navigator/api/layers \
  -d @layer.json -o coverage_map.svg
```

## Splunk - 杀伤链阶段查询

### 阶段 3 检测（投递）
```spl
index=email sourcetype=exchange action=delivered
| eval has_macro=if(match(attachment, "\.(docm|xlsm|pptm)$"), 1, 0)
| where has_macro=1
| stats count by sender, subject, attachment
```

### 阶段 6 检测（C2）
```spl
index=proxy OR index=firewall
| stats count AS connections, dc(dest) AS unique_dests by src_ip
| where connections > 100 AND unique_dests < 3
| sort - connections
```

## Elastic Security EQL

### 多阶段检测
```eql
sequence by host.name with maxspan=1h
  [process where event.action == "start" and process.name == "WINWORD.EXE"]
  [process where event.action == "start" and process.parent.name == "WINWORD.EXE"]
  [network where destination.port == 443 and not destination.ip in ("known_good")]
```

## MISP - 杀伤链标记

### Galaxy 集群标签
```
misp-galaxy:kill-chain="reconnaissance"
misp-galaxy:kill-chain="delivery"
misp-galaxy:kill-chain="exploitation"
misp-galaxy:kill-chain="installation"
misp-galaxy:kill-chain="command-and-control"
misp-galaxy:kill-chain="actions-on-objectives"
```

### PyMISP 事件标记
```python
from pymisp import PyMISP, MISPEvent

misp = PyMISP("https://misp.example.com", "API_KEY")
event = MISPEvent()
event.add_tag("kill-chain:delivery")
event.add_tag("mitre-attack-pattern:T1566 - Phishing")
misp.update_event(event)
```

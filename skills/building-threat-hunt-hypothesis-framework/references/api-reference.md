# API 参考：威胁狩猎假设框架

## 假设结构
| 字段 | 描述 |
|------|------|
| hypothesis_id | 唯一标识符（HYP-XXXXXXXX） |
| technique_id | MITRE ATT&CK 技术（例如 T1059.001） |
| hypothesis_statement | 自然语言假设表述 |
| data_sources | 所需日志源 |
| priority | high / medium / low |
| status | planned / in_progress / completed |

## MITRE ATT&CK 数据源
```bash
# 下载 ATT&CK STIX 包
curl -O https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json

# 过滤 attack-pattern 对象以获取技术数据源
python3 -c "
import json
bundle = json.load(open('enterprise-attack.json'))
for obj in bundle['objects']:
    if obj.get('type') == 'attack-pattern' and not obj.get('x_mitre_deprecated'):
        eid = obj['external_references'][0]['external_id']
        ds = [d['source_name'] for d in obj.get('x_mitre_data_sources', [])]
        print(f'{eid}: {ds}')
"
```

## 狩猎成熟度模型（HMM）
| 级别 | 名称 | 描述 |
|------|------|------|
| HM0 | 初始 | 临时性，无文档流程 |
| HM1 | 最小 | 基本流程，有限数据源 |
| HM2 | 流程化 | 文档化假设，可重复狩猎 |
| HM3 | 创新 | 自定义分析，威胁情报驱动假设 |
| HM4 | 领先 | 自动化，机器学习辅助，持续狩猎 |

## 狩猎关键 Windows 事件 ID
| 事件 ID | 来源 | 用途 |
|---------|------|------|
| 4104 | PowerShell | 脚本块日志 |
| 4688 | Security | 进程创建 |
| 4624/4625 | Security | 登录成功/失败 |
| 4698 | Security | 计划任务创建 |
| 1 (Sysmon) | Sysmon | 带哈希的进程创建 |
| 3 (Sysmon) | Sysmon | 网络连接 |
| 10 (Sysmon) | Sysmon | 进程访问（LSASS） |
| 11 (Sysmon) | Sysmon | 文件创建 |

## Sigma 规则集成
```yaml
title: Suspicious PowerShell Execution
status: experimental
logsource:
    product: windows
    service: powershell
detection:
    selection:
        EventID: 4104
        ScriptBlockText|contains:
            - 'Invoke-Mimikatz'
            - 'Invoke-Expression'
    condition: selection
level: high
```

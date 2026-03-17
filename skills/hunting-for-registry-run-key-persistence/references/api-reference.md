# 注册表 Run 键持久化（T1547.001）检测参考

## Sysmon 事件 ID 13 - RegistryEvent（值设置）

### 事件字段
| 字段 | 描述 |
|------|------|
| `UtcTime` | 注册表修改时间戳 |
| `ProcessGuid` | 唯一进程标识符 |
| `Image` | 修改进程的完整路径 |
| `TargetObject` | 完整注册表键路径 + 值名称 |
| `Details` | 新注册表值数据 |
| `User` | 用户账户上下文 |

### 需监控的注册表路径

```
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders
HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders
```

## Sysmon 配置

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="RegistryPersistence" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">CurrentVersion\Run</TargetObject>
        <TargetObject condition="contains">CurrentVersion\RunOnce</TargetObject>
        <TargetObject condition="contains">Explorer\Shell Folders</TargetObject>
      </RegistryEvent>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

## Splunk 检测查询

```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)CurrentVersion\\\\Run")
| eval suspicious=if(match(Details, "(?i)(temp|appdata|downloads|programdata)"), "yes", "no")
| where suspicious="yes"
| stats count by Image, TargetObject, Details, User, host
```

## Sigma 规则

```yaml
title: Suspicious Run Key Persistence
status: stable
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    EventType: SetValue
    TargetObject|contains: '\CurrentVersion\Run'
  filter_legitimate:
    Details|contains:
      - 'SecurityHealth'
      - 'WindowsDefender'
  condition: selection and not filter_legitimate
level: medium
tags:
  - attack.persistence
  - attack.t1547.001
```

## Windows 注册表查询（reg.exe）

```cmd
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
```

## CLI 使用方法

```bash
python agent.py --input sysmon_events.json --output report.json
python agent.py --input registry_snapshot.json --output report.json
```

## MITRE ATT&CK 参考

- **技术**：T1547.001 - 启动或登录自动启动执行：注册表 Run 键
- **战术**：持久化
- **平台**：Windows
- **检测**：Sysmon 事件 13、Windows 安全事件 4657

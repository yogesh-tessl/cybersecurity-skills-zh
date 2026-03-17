# API 参考：狩猎 Webshell 活动

## 进程树检测

| 父进程 | 子进程 | 严重性 |
|--------|--------|--------|
| w3wp.exe | cmd.exe、powershell.exe | 严重 |
| httpd/apache2 | bash、sh、python | 严重 |
| tomcat/java | cmd.exe、bash | 严重 |
| nginx | bash、sh | 严重 |

## Splunk SPL——Web 服务器派生 Shell

```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)(w3wp|httpd|apache2|nginx|tomcat)")
| where match(Image, "(?i)(cmd\.exe|powershell|bash|whoami|net\.exe)")
| table _time Computer ParentImage Image CommandLine User
```

## KQL——Web Shell 进程链

```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd", "apache2", "nginx")
| where FileName in~ ("cmd.exe", "powershell.exe", "bash", "whoami.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## Web 访问日志模式

```python
webshell_patterns = [
    r"POST\s+.*\.(asp|aspx|php|jsp)\s+",   # POST 到脚本文件
    r"cmd=|exec=|command=|shell=",           # 命令参数
    r"c99shell|r57shell|b374k|weevely",      # 已知 Webshell 名称
]
```

## Sigma 规则——Webshell 检测

```yaml
title: Webshell Spawning Shell Process
logsource:
  category: process_creation
  product: windows
detection:
  parent:
    ParentImage|endswith: '\w3wp.exe'
  child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  condition: parent and child
level: critical
tags:
  - attack.persistence
  - attack.t1505.003
```

### 参考资料

- MITRE T1505.003: https://attack.mitre.org/techniques/T1505/003/
- SANS Webshell Detection: https://www.sans.org/white-papers/
- Sigma webshell rules: https://github.com/SigmaHQ/sigma

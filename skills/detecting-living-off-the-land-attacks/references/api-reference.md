# API 参考：检测离地攻击（Living Off the Land）

## LOLBAS 项目
- 网站：https://lolbas-project.github.io/
- API：https://lolbas-project.github.io/api/lolbas.json
- GitHub：https://github.com/LOLBAS-Project/LOLBAS

## 关键 LOLBin 与 MITRE 映射
| 二进制文件 | MITRE ATT&CK | 滥用类型 |
|-----------|-------------|---------|
| certutil.exe | T1140, T1105 | 文件下载、解码 |
| mshta.exe | T1218.005 | 通过 HTA 执行脚本 |
| rundll32.exe | T1218.011 | 代理执行 |
| regsvr32.exe | T1218.010 | COM Scriptlet 执行 |
| msbuild.exe | T1127.001 | 代码编译 |
| bitsadmin.exe | T1197, T1105 | 文件下载、持久化 |
| wmic.exe | T1047 | WMI 执行 |
| cscript.exe | T1059.005 | VBS/JS 脚本执行 |
| installutil.exe | T1218.004 | .NET 安装绕过 |
| powershell.exe | T1059.001 | 脚本执行 |

## 用于检测的 Sysmon 事件 ID
| 事件 ID | 描述 |
|--------|------|
| 1 | 进程创建（CommandLine、ParentImage） |
| 3 | 网络连接（检测下载行为） |
| 7 | 镜像加载（DLL 侧加载） |
| 11 | 文件创建（投放的载荷） |
| 15 | FileCreateStreamHash（ADS 滥用） |

## LOLBin 检测 Sigma 规则
```yaml
title: Certutil File Download
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\certutil.exe'
        CommandLine|contains|all:
            - 'urlcache'
            - 'split'
            - 'http'
    condition: selection
level: high
tags:
    - attack.defense_evasion
    - attack.t1140
```

## Splunk SPL 检测
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|bitsadmin)\\.exe$")
| eval suspicious=case(
    like(CommandLine, "%urlcache%"), "certutil download",
    like(CommandLine, "%javascript:%"), "script execution",
    like(CommandLine, "%-enc %"), "encoded command",
    true(), "review")
| where suspicious!="review"
| table _time Computer User Image CommandLine ParentImage suspicious
```

## 可疑父子进程关系
| 父进程 | 可疑子进程 |
|--------|-----------|
| winword.exe | cmd.exe、powershell.exe、mshta.exe |
| excel.exe | cmd.exe、powershell.exe、wmic.exe |
| outlook.exe | powershell.exe、cmd.exe |
| wmiprvse.exe | powershell.exe、cmd.exe |

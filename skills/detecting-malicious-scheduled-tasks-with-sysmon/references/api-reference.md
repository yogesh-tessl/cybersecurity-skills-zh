# 使用 Sysmon 检测恶意计划任务——API 参考

## 相关事件 ID

| 事件 ID | 来源 | 描述 |
|---------|------|------|
| 1 | Sysmon | 进程创建——捕获带完整命令行的 schtasks.exe |
| 11 | Sysmon | 文件创建——任务 XML 写入 System32\Tasks |
| 12/13 | Sysmon | 注册表创建/设置——任务注册表修改 |
| 4698 | Security | 计划任务注册（包含任务 XML 内容） |
| 4702 | Security | 计划任务更新 |
| 4699 | Security | 计划任务删除 |

## schtasks.exe 可疑标志

| 标志 | 描述 | 检测价值 |
|------|------|---------|
| `/create` | 创建新任务 | 基线检测 |
| `/s <host>` | 远程系统目标 | 横向移动指标 |
| `/ru SYSTEM` | 以 SYSTEM 运行 | 权限提升 |
| `/sc onstart` | 系统启动时运行 | 持久化 |
| `/tr "powershell -enc"` | 编码 PowerShell payload | 混淆 |
| `/tn \Microsoft\Windows\*` | 伪装成 Microsoft 任务 | 规避 |

## Splunk 检测查询

```spl
index=sysmon EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| eval suspicious=if(match(CommandLine,"(?i)(\\\\users\\\\public|\\\\temp\\\\|\\-enc)"),"YES","NO")
| where suspicious="YES"
```

```spl
index=wineventlog EventCode=4698
| spath input=TaskContent
| search Command="*powershell*" OR Command="*cmd.exe*"
```

## Sysmon 配置（任务监控）

```xml
<RuleGroup groupRelation="or">
  <ProcessCreate onmatch="include">
    <Image condition="end with">schtasks.exe</Image>
    <Image condition="end with">at.exe</Image>
  </ProcessCreate>
  <FileCreate onmatch="include">
    <TargetFilename condition="contains">\Windows\System32\Tasks\</TargetFilename>
  </FileCreate>
</RuleGroup>
```

## MITRE ATT&CK

| 技术 | ID | 描述 |
|------|----|------|
| 计划任务/作业 | T1053.005 | 创建/修改计划任务用于持久化 |
| 横向移动 | T1021 | 通过 schtasks /s 进行远程任务创建 |

## 外部参考

- [Sysmon 配置指南](https://github.com/SwiftOnSecurity/sysmon-config)
- [Splunk 计划任务检测](https://research.splunk.com/endpoint/7feb7972-7ac3-11eb-bac8-acde48001122/)
- [Red Canary: 计划任务](https://redcanary.com/threat-detection-report/techniques/scheduled-task/)

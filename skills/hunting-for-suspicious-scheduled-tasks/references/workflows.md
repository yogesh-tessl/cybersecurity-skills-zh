# 详细狩猎工作流程 - 可疑计划任务（Suspicious Scheduled Tasks）

## 阶段 1：任务枚举
```powershell
# 导出完整任务详情
Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "\\Microsoft\\" } |
    ForEach-Object { $_ | Get-ScheduledTaskInfo; $_.Actions | Select-Object Execute, Arguments }

# 检查注册表中的隐藏任务
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree" -Recurse
```

## 阶段 2：SIEM 分析
```spl
index=wineventlog EventCode=4698
| spath output=TaskName path=EventData.TaskName
| spath output=TaskContent path=EventData.TaskContent
| rex field=TaskContent "<Command>(?<cmd>[^<]+)</Command>"
| rex field=TaskContent "<Arguments>(?<args>[^<]+)</Arguments>"
| table _time Computer SubjectUserName TaskName cmd args
```

## 阶段 3：远程任务创建检测
```spl
index=sysmon EventCode=1 Image="*\\schtasks.exe"
| where match(CommandLine, "(?i)/create.*/s\s+")
| rex field=CommandLine "/s\s+(?<remote_host>\S+)"
| table _time Computer User remote_host CommandLine
```

## 阶段 4：响应
1. 删除恶意计划任务
2. 检查任务 XML 定义中的隐藏参数
3. 对整个机队中所有非 Microsoft 计划任务进行审计
4. 部署针对可疑任务创建行为的检测规则

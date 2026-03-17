# 数据暂存检测——API 参考

## MITRE ATT&CK T1074——数据暂存

- **T1074.001** 本地数据暂存——外泄前将文件集中到本地系统
- **T1074.002** 远程数据暂存——将文件暂存到远程系统或网络共享
- **T1560.001** 使用工具压缩——使用 7-Zip、RAR、tar 等压缩数据

## 压缩工具检测签名

### 7-Zip（7z.exe）
```
7z.exe a -pPASSWORD -mhe=on archive.7z C:\Users\target\Documents\*
7z.exe a -v50m split_archive.7z C:\sensitive\data\
```

### WinRAR（rar.exe）
```
rar.exe a -hp"password" -r archive.rar C:\Users\*\Documents\
winrar.exe a -p"pass" -ep1 exfil.rar @filelist.txt
```

### PowerShell Compress-Archive
```powershell
Compress-Archive -Path C:\StagingDir\* -DestinationPath C:\Temp\data.zip
```

### makecab.exe（LOLBin）
```
makecab.exe C:\sensitive\file.docx C:\Temp\file.cab
```

## Sysmon 检测查询

### Sysmon 事件 ID 1——压缩进程创建
```
EventID=1 AND (Image="*7z.exe" OR Image="*rar.exe" OR Image="*tar*")
  AND CommandLine="*-p*"
```

### Sysmon 事件 ID 11——暂存目录文件创建
```
EventID=11 AND (TargetFilename="*\\Temp\\*.zip" OR TargetFilename="*\\Temp\\*.7z"
  OR TargetFilename="*\\ProgramData\\*.rar")
```

## Splunk SPL 查询

```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(7z|rar|winrar|tar|zip)\.exe$")
| stats count by User, Image, CommandLine, ParentImage
| where count > 3

index=sysmon EventCode=11
| where match(TargetFilename, "(?i)\\\\(temp|programdata|\\$recycle)\\\\.*\.(zip|7z|rar|tar)")
| stats dc(TargetFilename) as unique_files, sum(FileSize) as total_bytes by User
| where total_bytes > 104857600
```

## Elastic KQL 查询

```
process.name: ("7z.exe" or "rar.exe" or "winrar.exe")
  and process.args: ("-p*" or "-hp*" or "-mhe=on")

file.path: (*\\Temp\\*.zip or *\\Temp\\*.7z or *\\ProgramData\\*.rar)
  and event.action: "creation"
```

## 常见暂存目录

| 操作系统 | 目录 |
|---------|------|
| Windows | `C:\Windows\Temp`、`C:\Users\Public`、`C:\ProgramData`、`C:\$Recycle.Bin`、`C:\PerfLogs` |
| Linux | `/tmp`、`/var/tmp`、`/dev/shm` |

## Atomic Red Team 测试（T1074.001）

```bash
# 模拟本地数据暂存
mkdir /tmp/staging
cp /home/user/Documents/*.pdf /tmp/staging/
tar -czf /tmp/staging/exfil.tar.gz /tmp/staging/*.pdf
```

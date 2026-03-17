# 详细狩猎工作流程 - 终端日志中的 LOLBins 执行检测

## 阶段 1：建立 LOLBin 基线

### 步骤 1.1 - 分析正常 LOLBin 使用情况
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|msbuild|installutil|cmstp|bitsadmin|wmic)\.exe$")
| stats count by Image CommandLine ParentImage User Computer
| sort -count
```

### 步骤 1.2 - 识别标准父子进程关系
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32)\.exe$")
| stats count by ParentImage Image
| sort -count
| head 50
```

## 阶段 2：狩猎下载拉取器（Download Cradle）

### 步骤 2.1 - Certutil 下载检测
```spl
index=sysmon EventCode=1 Image="*\\certutil.exe"
| where match(CommandLine, "(?i)(-urlcache|-decode|-encode|-verifyctl)")
| table _time Computer User Image CommandLine ParentImage
```

### 步骤 2.2 - Bitsadmin 传输检测
```spl
index=sysmon EventCode=1 Image="*\\bitsadmin.exe"
| where match(CommandLine, "(?i)(/transfer|/create|/addfile|/resume)")
| table _time Computer User CommandLine ParentImage
```

### 步骤 2.3 - PowerShell 下载拉取器
```spl
index=sysmon EventCode=1 Image="*\\powershell.exe"
| where match(CommandLine, "(?i)(DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|iwr|wget|curl|Start-BitsTransfer|Net\.WebClient)")
| table _time Computer User CommandLine ParentImage
```

## 阶段 3：狩猎代理执行（Proxy Execution）

### 步骤 3.1 - Regsvr32 Squiblydoo
```spl
index=sysmon EventCode=1 Image="*\\regsvr32.exe"
| where match(CommandLine, "(?i)(/s.*(/n|/i:))|scrobj\.dll|http")
| table _time Computer User CommandLine ParentImage
```

### 步骤 3.2 - MSBuild 内联任务执行
```spl
index=sysmon EventCode=1 Image="*\\MSBuild.exe"
| where NOT match(ParentImage, "(?i)(devenv|msbuild|visual studio)")
| where match(CommandLine, "(?i)\\\\(temp|appdata|users|public)")
| table _time Computer User CommandLine ParentImage
```

### 步骤 3.3 - Mshta 远程执行
```spl
index=sysmon EventCode=1 Image="*\\mshta.exe"
| where match(CommandLine, "(?i)(http|https|javascript|vbscript)")
| table _time Computer User CommandLine ParentImage
```

## 阶段 4：狩猎异常父进程

### 步骤 4.1 - Office 应用派生 LOLBins
```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)(winword|excel|powerpnt|outlook|onenote)\.exe$")
| where match(Image, "(?i)(cmd|powershell|certutil|mshta|rundll32|regsvr32|wscript|cscript)\.exe$")
| table _time Computer User ParentImage Image CommandLine
```

### 步骤 4.2 - Web 服务器派生系统二进制文件
```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)(w3wp|httpd|nginx|tomcat)\.exe$")
| where match(Image, "(?i)(cmd|powershell|certutil|whoami|net|net1|nltest)\.exe$")
| table _time Computer User ParentImage Image CommandLine
```

## 阶段 5：与网络活动关联

### 步骤 5.1 - LOLBin 网络连接
```spl
index=sysmon EventCode=3
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|msbuild|bitsadmin|wscript)\.exe$")
| where NOT cidrmatch("10.0.0.0/8", DestinationIp)
| table _time Computer Image DestinationIp DestinationPort DestinationHostname
```

## 阶段 6：响应动作

1. 在代理/防火墙处封锁已识别的恶意 URL 和 IP
2. 如确认存在活动失陷则隔离终端
3. 采集进程内存转储用于恶意软件分析
4. 针对观察到的模式部署有针对性的检测规则
5. 更新应用控制策略以限制 LOLBin 滥用

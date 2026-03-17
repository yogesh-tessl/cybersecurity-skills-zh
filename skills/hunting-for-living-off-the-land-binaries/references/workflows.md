# 详细狩猎工作流程 - LOLBins（离地攻击二进制文件）

## 阶段 1：情报收集

### 步骤 1.1 - 回顾当前威胁态势
- 检查 LOLBAS Project 中新增的二进制文件
- 审查威胁情报订阅源中滥用 LOLBins 的活跃攻击活动
- 与 CISA 通告和厂商威胁报告进行关联
- 识别与环境 OS 版本相关的 LOLBins

### 步骤 1.2 - 确定目标 LOLBins 优先级
- 按当前攻击活动中的流行程度对 LOLBins 进行排序
- 考虑哪些 LOLBins 尚无现有检测规则
- 重点关注具备下载、执行和编码能力的 LOLBins
- 映射至 MITRE ATT&CK Navigator 以发现覆盖空白

## 阶段 2：数据采集

### 步骤 2.1 - Sysmon 进程创建查询（事件 ID 1）
```
EventID=1 AND (
  Image CONTAINS "certutil.exe" OR
  Image CONTAINS "mshta.exe" OR
  Image CONTAINS "rundll32.exe" OR
  Image CONTAINS "regsvr32.exe" OR
  Image CONTAINS "msiexec.exe" OR
  Image CONTAINS "cmstp.exe" OR
  Image CONTAINS "wmic.exe" OR
  Image CONTAINS "bitsadmin.exe" OR
  Image CONTAINS "msbuild.exe"
)
```

### 步骤 2.2 - LOLBin 网络活动的 Splunk SPL 查询
```spl
index=sysmon EventCode=3
| where match(Image, "(?i)(certutil|mshta|rundll32|regsvr32|msiexec|bitsadmin)\.exe$")
| stats count by Image, DestinationIp, DestinationPort, User
| where DestinationIp!="10.*" AND DestinationIp!="172.16.*" AND DestinationIp!="192.168.*"
| sort -count
```

### 步骤 2.3 - Microsoft Defender for Endpoint KQL 查询
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("certutil.exe","mshta.exe","rundll32.exe","regsvr32.exe","bitsadmin.exe","cmstp.exe")
| where ProcessCommandLine has_any ("http","ftp","urlcache","-decode","/i:","scrobj.dll","-enc")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

## 阶段 3：基线分析

### 步骤 3.1 - 建立正常使用模式
- 统计每个终端每天每个 LOLBin 的执行次数
- 记录标准父进程（如 IT 管理员场景：explorer.exe -> certutil.exe）
- 记录合法使用的典型命令行参数
- 注意时间段规律（工作时间 vs. 非工作时间）

### 步骤 3.2 - 构建频率分析
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(certutil|mshta|rundll32)\.exe$")
| timechart span=1h count by Image
| eventstats avg(certutil.exe) as avg_certutil, stdev(certutil.exe) as stdev_certutil
| where certutil.exe > (avg_certutil + 3*stdev_certutil)
```

## 阶段 4：异常检测

### 步骤 4.1 - 可疑命令行指标
| LOLBin | 可疑参数 | 原因 |
|--------|---------|------|
| certutil.exe | `-urlcache -split -f` | 远程文件下载 |
| certutil.exe | `-encode` / `-decode` | 数据编码/混淆 |
| mshta.exe | `javascript:` 或 `vbscript:` | 内联脚本执行 |
| regsvr32.exe | `/s /n /u /i:http` | 远程 SCT 执行（Squiblydoo） |
| rundll32.exe | `javascript:` | 脚本执行代理 |
| bitsadmin.exe | `/transfer` 附带 URL | 文件下载 |
| msiexec.exe | `/q /i http://` | 静默远程 MSI 安装 |
| cmstp.exe | `/s /ns` 附带 INF 文件 | UAC 绕过 |

### 步骤 4.2 - 异常父子进程关系
以下父进程派生 LOLBins 时需标记：
- `winword.exe` -> `certutil.exe`（文档下载载荷）
- `outlook.exe` -> `mshta.exe`（邮件启动 HTA）
- `wmiprvse.exe` -> `rundll32.exe`（WMI 横向移动）
- `svchost.exe` -> `regsvr32.exe`（服务派生代理执行）

## 阶段 5：关联与情报丰富

### 步骤 5.1 - 网络关联
- 将 LOLBin 网络连接与威胁情报域名/IP 列表匹配
- 在 VirusTotal、AbuseIPDB 中检查目标 IP
- 验证域名是否为新近注册（DGA 检测）
- 与 DNS 查询日志关联以发现可疑解析

### 步骤 5.2 - 文件活动关联
- 追踪 LOLBin 进程创建的文件
- 对照威胁情报订阅源检查文件哈希
- 监控向异常目录（Temp、AppData、ProgramData）写入的文件
- 查找 ADS（交替数据流）使用情况

## 阶段 6：文档与响应

### 步骤 6.1 - 记录发现
- 记录所有确认为真正的发现及证据
- 记录误报模式以用于调优
- 更新检测分析规则（新增特征）
- 为已识别威胁创建失陷指标列表

### 步骤 6.2 - 更新检测覆盖
- 为识别出的模式编写或更新 Sigma 规则
- 部署新的 EDR 检测规则
- 更新 SIEM 关联规则
- 将发现添加至 MITRE ATT&CK Navigator 热力图

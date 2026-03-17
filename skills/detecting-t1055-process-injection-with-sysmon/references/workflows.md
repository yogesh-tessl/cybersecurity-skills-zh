# 详细狩猎工作流程 - T1055 进程注入（Process Injection）

## 阶段 1：CreateRemoteThread 检测（Sysmon 事件 8）

### 步骤 1.1 - 识别所有远程线程创建
```spl
index=sysmon EventCode=8
| where SourceImage!=TargetImage
| stats count by SourceImage TargetImage Computer
| sort -count
```

### 步骤 1.2 - 过滤高价值目标进程
```spl
index=sysmon EventCode=8
| where match(TargetImage, "(?i)(svchost|explorer|lsass|winlogon|spoolsv|dllhost|RuntimeBroker)\.exe$")
| where NOT match(SourceImage, "(?i)(csrss|lsass|services|svchost|MsMpEng|vmtoolsd)\.exe$")
| stats count values(Computer) as hosts by SourceImage TargetImage
| sort -count
```

## 阶段 2：ProcessAccess 分析（Sysmon 事件 10）

### 步骤 2.1 - 高权限跨进程访问
```spl
index=sysmon EventCode=10
| where GrantedAccess IN ("0x1FFFFF", "0x1F3FFF", "0x143A", "0x1F0FFF")
| where NOT match(SourceImage, "(?i)(MsMpEng|csrss|lsass|services|svchost|taskmgr|procexp)\.exe$")
| where match(TargetImage, "(?i)(lsass|svchost|explorer|winlogon)\.exe$")
| table _time Computer SourceImage TargetImage GrantedAccess CallTrace
```

### 步骤 2.2 - 针对 LSASS 的凭据窃取访问
```spl
index=sysmon EventCode=10
| where match(TargetImage, "(?i)lsass\.exe$")
| where match(GrantedAccess, "(0x1FFFFF|0x1F3FFF|0x0040|0x143A)")
| where NOT match(SourceImage, "(?i)(csrss|lsass|svchost|MsMpEng|WmiPrvSE)\.exe$")
| table _time Computer SourceImage GrantedAccess CallTrace
```

## 阶段 3：DLL 注入检测（Sysmon 事件 7）

### 步骤 3.1 - 从用户可写路径加载的 DLL
```spl
index=sysmon EventCode=7
| where match(ImageLoaded, "(?i)\\(temp|appdata|downloads|users\\[^\\]+\\desktop)\\")
| where match(Image, "(?i)(svchost|explorer|winlogon|services)\.exe$")
| table _time Computer Image ImageLoaded Hashes Signed
```

### 步骤 3.2 - 系统进程中的未签名 DLL
```spl
index=sysmon EventCode=7
| where Signed="false"
| where match(Image, "(?i)\\(svchost|services|lsass|explorer)\.exe$")
| table _time Computer Image ImageLoaded Hashes SignatureStatus
```

## 阶段 4：进程镂空（Process Hollowing）检测（Sysmon 事件 25）

### 步骤 4.1 - ProcessTampering 事件
```spl
index=sysmon EventCode=25
| table _time Computer Image Type RuleName User
```

## 阶段 5：关联分析与调查

### 步骤 5.1 - 构建完整攻击链
```spl
index=sysmon (EventCode=1 OR EventCode=8 OR EventCode=10 OR EventCode=25)
| where match(SourceImage, "[suspected_injector]") OR match(Image, "[suspected_injector]")
| sort _time
| table _time EventCode Image SourceImage TargetImage CommandLine GrantedAccess
```

### 步骤 5.2 - 内存分析
对于确认的注入，使用以下工具捕获进程内存：
- PE-sieve：自动扫描镂空/注入进程
- Moneta：内存区域异常检测
- Volatility malfind 插件：离线内存取证（Memory Forensics）

## 阶段 6：响应

1. 通过 EDR 隔离受影响终端
2. 清理前捕获内存转储
3. 识别并移除注入恶意软件
4. 检查被注入代码部署的持久化（Persistence）机制
5. 在环境中横向扫描相同注入技术的指标

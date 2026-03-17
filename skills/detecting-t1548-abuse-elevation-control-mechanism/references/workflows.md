# 详细狩猎工作流程 - T1548 滥用提权控制机制（Elevation Control Mechanism）

## 阶段 1：基于注册表的 UAC 绕过检测

### 步骤 1.1 - 监控 UAC 注册表键
```spl
index=sysmon (EventCode=12 OR EventCode=13)
| where match(TargetObject, "(?i)(ms-settings|mscfile|exefile|Folder)\\\\shell\\\\open\\\\command")
| table _time Computer User Image TargetObject Details EventCode
```

### 步骤 1.2 - 检测 UAC 策略变更
```spl
index=sysmon EventCode=13
| where match(TargetObject, "(?i)Policies\\\\System\\\\(EnableLUA|ConsentPromptBehaviorAdmin)")
| table _time Computer User Image TargetObject Details
```

## 阶段 2：自动提权进程链检测

### 步骤 2.1 - 可疑的自动提权启动
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(fodhelper|computerdefaults|eventvwr|sdclt|slui)\.exe$")
| where NOT match(ParentImage, "(?i)(explorer\.exe|svchost\.exe)$")
| stats count by Image ParentImage Computer User
```

### 步骤 2.2 - 自动提权进程的子进程
```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)(fodhelper|computerdefaults|eventvwr|sdclt|slui)\.exe$")
| where match(Image, "(?i)(cmd|powershell|wscript|cscript|mshta)\.exe$")
| table _time Computer Image CommandLine ParentImage User
```

## 阶段 3：Linux 提权滥用

### 步骤 3.1 - Setuid 二进制文件狩猎
```bash
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null
```

### 步骤 3.2 - Sudo 滥用检测
```spl
index=linux sourcetype=syslog
| where match(_raw, "(?i)sudo.*COMMAND=")
| where NOT match(_raw, "(?i)(apt-get|yum|systemctl|service)")
| table _time host user command
```

## 阶段 4：响应
1. 回滚恶意注册表修改
2. 调查以提升权限执行了哪些操作
3. 将 UAC 设置为最高级别（始终通知）
4. 部署针对 UAC 绕过的 ASR 规则
5. 监控重复的权限提升尝试

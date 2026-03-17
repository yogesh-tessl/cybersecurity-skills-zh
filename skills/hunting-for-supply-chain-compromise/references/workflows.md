# 详细狩猎工作流程 - 供应链攻击（Supply Chain Compromise）狩猎

## 阶段 1：数据收集与查询

### Splunk SPL 查询
```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)(update|installer|setup|patch|deploy)")
| where match(Image, "(?i)(cmd|powershell|wscript|cscript|mshta)")
| where NOT match(ParentImage, "(?i)(Windows\\SoftwareDistribution)")
| table _time Computer User ParentImage Image CommandLine
```

### KQL 查询（Microsoft Defender for Endpoint）
```kql
DeviceProcessEvents
| where InitiatingProcessFileName matches regex @"(?i)(update|installer|setup|patch)"
| where FileName in~ ("cmd.exe","powershell.exe","wscript.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## 阶段 2：基线建立与异常检测

### 步骤 2.1 - 建立正常行为基线
- 收集目标技术 30 天的历史数据
- 记录预期的模式、频率和合法用例
- 识别已知误报来源并记录例外情况
- 为关键指标构建统计基线（均值、标准差）

### 步骤 2.2 - 识别异常
- 将当前活动与 30 天基线进行比较
- 标记超过正常值 3 个标准差的事件
- 按风险评分和潜在业务影响对异常进行优先排序
- 与威胁情报（Threat Intelligence）交叉比对已知 IOC

## 阶段 3：调查与关联分析

### 步骤 3.1 - 深度分析
- 对每个异常收集完整的进程树上下文
- 与网络活动、文件操作和认证事件进行关联
- 检查二进制签名、文件哈希值和证书有效性
- 审查用户账户上下文和访问模式

### 步骤 3.2 - 攻击链重构
- 将发现结果映射到 MITRE ATT&CK 杀伤链阶段
- 识别初始访问向量（如适用）
- 追踪横向移动（Lateral Movement）和权限提升（Privilege Escalation）路径
- 确定数据访问范围和潜在的数据外泄（Exfiltration）情况

## 阶段 4：验证与响应

### 步骤 4.1 - 真/误报判定
- 与系统所有者和 IT 运营团队核实发现结果
- 检查变更管理记录中的授权活动
- 验证用户上下文（授权操作与账户失陷）
- 为每项发现记录判定依据

### 步骤 4.2 - 响应行动
- 对已确认的威胁：启动事件响应（Incident Response）流程
- 对检测空白：创建或更新检测规则
- 对误报：调整现有规则并更新排除项
- 以经验教训（Lessons Learned）更新威胁狩猎响应手册

## 阶段 5：文档记录与报告

### 步骤 5.1 - 狩猎报告
- 总结假设、方法论和发现结果
- 包含所有已执行的查询及其结果
- 记录发现的 IOC 和创建的检测规则
- 提供安全改进建议

### 步骤 5.2 - 知识库更新
- 将发现结果添加到威胁情报平台
- 更新 MITRE ATT&CK 覆盖热力图
- 以 Sigma 格式共享检测规则
- 安排对相关技术的后续狩猎

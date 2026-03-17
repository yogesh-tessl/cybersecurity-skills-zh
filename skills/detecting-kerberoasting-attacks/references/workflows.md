# 详细狩猎工作流程 - 检测 Kerberoasting 攻击

## 阶段 1：数据收集与查询

### Splunk SPL 查询
```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where Service_Name!="krbtgt" AND NOT match(Service_Name, "\\$")
| stats count dc(Service_Name) as unique_services by Account_Name Client_Address
| where unique_services > 5
| sort -unique_services
```

### KQL 查询（Microsoft Defender for Endpoint）
```kql
SecurityEvent
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize ServiceCount=dcount(ServiceName), Services=make_set(ServiceName) by SubjectUserName, IpAddress
| where ServiceCount > 5
```

## 阶段 2：基线建立与异常检测

### 步骤 2.1 - 建立正常行为基线
- 收集目标技术 30 天的历史数据
- 记录预期的模式、频率和合法使用场景
- 识别已知的误报来源并记录例外情况
- 构建关键指标的统计基线（均值、标准差）

### 步骤 2.2 - 识别异常
- 将当前活动与 30 天基线对比
- 标记超过正常值 3 个标准差的事件
- 按风险评分和潜在业务影响对异常进行优先级排序
- 与威胁情报交叉核验已知 IOC

## 阶段 3：调查与关联分析

### 步骤 3.1 - 深度分析
- 对每个异常，收集完整的进程树上下文
- 与网络活动、文件操作和认证事件进行关联
- 检查二进制签名、文件哈希值和证书有效性
- 审查用户账户上下文和访问模式

### 步骤 3.2 - 攻击链重建
- 将发现映射到 MITRE ATT&CK 杀伤链阶段
- 识别初始访问向量（如适用）
- 追踪横向移动（lateral movement）和权限提升（privilege escalation）路径
- 确定数据访问和潜在数据外泄（exfiltration）情况

## 阶段 4：验证与响应

### 步骤 4.1 - 真/假阳性判定
- 与系统所有者和 IT 运维团队核实发现
- 检查变更管理记录中的已授权操作
- 验证用户上下文（授权操作 vs. 失陷账户）
- 记录每个发现的判定依据

### 步骤 4.2 - 响应行动
- 确认威胁：启动事件响应（Incident Response）流程
- 发现检测盲点：创建或更新检测规则
- 确认误报：调整现有规则，更新排除项
- 更新威胁狩猎响应手册，记录经验教训

## 阶段 5：文档记录与报告

### 步骤 5.1 - 狩猎报告
- 汇总假设、方法论和发现
- 包含所有执行的查询及其结果
- 记录发现的 IOC 和创建的检测规则
- 提供安全改进建议

### 步骤 5.2 - 知识库更新
- 将发现添加至威胁情报平台
- 更新 MITRE ATT&CK 覆盖热图
- 以 Sigma 格式共享检测规则
- 安排针对相关技术的后续狩猎

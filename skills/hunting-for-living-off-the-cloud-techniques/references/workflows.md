# 详细狩猎工作流程 - 狩猎离地云（Living Off The Cloud）技术

## 阶段 1：数据采集与查询

### Splunk SPL 查询
```spl
index=proxy
| where match(dest, "(?i)(pastebin|discord|telegram|notion|trello|slack|github\.io|workers\.dev|azurewebsites\.net|firebaseio)")
| where method IN ("POST", "PUT")
| stats sum(bytes_out) as uploaded count by src_ip dest user
| where count > 20 OR uploaded > 10485760
```

### KQL 查询（Microsoft Defender for Endpoint）
```kql
DeviceNetworkEvents
| where RemoteUrl has_any ("pastebin.com","discord.com","api.telegram.org","notion.so","trello.com")
| summarize Count=count(), BytesOut=sum(SentBytes) by DeviceName, RemoteUrl
| where Count > 20
```

## 阶段 2：基线建立与异常检测

### 步骤 2.1 - 建立正常行为基线
- 采集目标技术的 30 天历史数据
- 记录预期的模式、频率和合法使用场景
- 识别已知误报来源并记录例外情况
- 为关键指标构建统计基线（均值、标准差）

### 步骤 2.2 - 识别异常
- 将当前活动与 30 天基线进行比较
- 标记超出正常值 3 个标准差的事件
- 按风险评分和潜在业务影响对异常进行优先排序
- 与威胁情报（Threat Intelligence）交叉比对已知失陷指标（IOC）

## 阶段 3：调查与关联分析

### 步骤 3.1 - 深度分析
- 对每个异常，采集完整的进程树上下文
- 与网络活动、文件操作及认证事件进行关联
- 检查二进制签名、文件哈希及证书有效性
- 审查用户账户上下文和访问模式

### 步骤 3.2 - 攻击链重建
- 将发现映射至 MITRE ATT&CK 杀伤链（Kill Chain）阶段
- 如适用，识别初始访问向量
- 追踪横向移动（Lateral Movement）和权限提升（Privilege Escalation）路径
- 确定数据访问范围和潜在数据外泄（Exfiltration）

## 阶段 4：验证与响应

### 步骤 4.1 - 真正/误报判定
- 与系统所有者和 IT 运营团队核实发现
- 检查变更管理记录中的授权活动
- 验证用户上下文（授权操作 vs. 失陷账户）
- 记录每条发现的判定依据

### 步骤 4.2 - 响应动作
- 对于已确认威胁：启动事件响应（Incident Response）流程
- 对于检测空白：创建或更新检测规则
- 对于误报：调整现有规则并更新排除项
- 用经验教训（Lessons Learned）更新威胁狩猎（Threat Hunting）手册

## 阶段 5：文档与报告

### 步骤 5.1 - 狩猎报告
- 总结假设、方法论和发现
- 包含所有执行的查询及其结果
- 记录发现的失陷指标和创建的检测规则
- 提供安全改进建议

### 步骤 5.2 - 知识库更新
- 将发现添加至威胁情报平台
- 更新 MITRE ATT&CK 覆盖热力图
- 通过 Sigma 格式共享检测规则
- 安排针对相关技术的后续狩猎

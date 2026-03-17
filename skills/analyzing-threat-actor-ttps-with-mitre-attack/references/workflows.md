# MITRE ATT&CK 分析工作流程

## 工作流程 1：威胁行为者（Threat Actor）TTP 映射

```
[威胁报告] --> [提取行为] --> [映射到 ATT&CK] --> [Navigator 层]
                                                          |
                                                          v
                                                 [检测优先级]
```

### 步骤：
1. **报告摄入（Report Ingestion）**：获取威胁情报报告（供应商、OSINT、内部）
2. **行为提取（Behavior Extraction）**：识别报告中描述的对手行为
3. **技术映射（Technique Mapping）**：使用 ATT&CK 知识库将每种行为映射到 ATT&CK 技术 ID
4. **子技术精化（Sub-technique Precision）**：在流程细节允许时深入到子技术层级
5. **层创建（Layer Creation）**：生成包含映射技术的 ATT&CK Navigator 层
6. **优先级评估（Priority Assessment）**：按检测可行性和影响程度对技术排序

## 工作流程 2：检测差距分析

```
[当前检测] --> [检测层] --> [与威胁层叠加] --> [差距层]
                                                      |
                                                      v
                                            [工程积压列表]
```

### 步骤：
1. **检测清单（Detection Inventory）**：整理已映射到 ATT&CK 技术的现有检测规则
2. **检测层（Detection Layer）**：创建显示已检测技术的 Navigator 层（绿色）
3. **威胁层（Threat Layer）**：创建显示对手技术的层（红色）
4. **叠加分析（Overlay Analysis）**：合并两层以识别未覆盖的威胁技术
5. **差距优先级（Gap Prioritization）**：按威胁行为者相关性和检测可行性对差距排序
6. **工程计划（Engineering Plan）**：从优先差距创建检测工程积压列表

## 工作流程 3：跨组织对比

```
[组 A TTPs] --+
               |--> [交集分析] --> [共同技术] --> [优先检测]
[组 B TTPs] --+                                        |
               |                                       v
[组 C TTPs] --+                             [各组独有技术]
```

### 步骤：
1. **组选择（Group Selection）**：选择与您所在行业/地区相关的威胁组织
2. **TTP 提取（TTP Extraction）**：从 ATT&CK 中拉取每个组织的技术列表
3. **共同分析（Common Analysis）**：找出所有选定组织共用的技术
4. **独有分析（Unique Analysis）**：识别特定组织独有的技术
5. **检测投入产出比（Detection ROI）**：优先检测常用技术（最高覆盖投入产出比）
6. **行为者归因（Actor Attribution）**：将独有技术作为潜在归因指标

## 工作流程 4：攻击活动到 TTP 分析

```
[攻击活动 IOC] --> [沙箱/分析] --> [行为提取] --> [TTP 映射]
                                                        |
                                                        v
                                               [与已知组织比对]
                                                        |
                                                        v
                                               [归因假设]
```

### 步骤：
1. **IOC 收集（IOC Collection）**：收集攻击活动 IOC（恶意软件哈希、C2 域名、钓鱼邮件）
2. **动态分析（Dynamic Analysis）**：在沙箱中执行样本，捕获行为特征
3. **行为记录（Behavior Documentation）**：记录文件操作、注册表变更、网络连接、进程活动
4. **ATT&CK 映射（ATT&CK Mapping）**：将观察到的行为映射到技术和子技术
5. **组织比对（Group Comparison）**：将攻击活动 TTP 与已知组织画像比对
6. **归因评估（Attribution Assessment）**：基于 TTP 重叠评估归因可能性

## 工作流程 5：威胁驱动防御

```
[ATT&CK 映射] --> [数据源分析] --> [遥测评估] --> [控制映射]
                                                        |
                                                        v
                                               [安全路线图]
```

### 步骤：
1. **威胁画像（Threat Profile）**：识别相关威胁行为者及其技术
2. **数据源映射（Data Source Mapping）**：确定哪些数据源可以检测每种技术
3. **遥测审计（Telemetry Audit）**：评估当前已收集哪些数据源
4. **控制评估（Control Assessment）**：将现有安全控制映射到技术缓解措施
5. **差距识别（Gap Identification）**：找出既无检测也无缓解覆盖的技术
6. **路线图制定（Roadmap Creation）**：构建安全改进路线图，优先解决最高风险差距

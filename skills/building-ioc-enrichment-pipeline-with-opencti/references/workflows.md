# OpenCTI IOC 富化工作流程

## 工作流程 1：自动富化流水线

```
[新可观测对象创建] --> [RabbitMQ 队列] --> [富化连接器]
                                                |
                                    +-----------+-----------+
                                    |           |           |
                                    v           v           v
                              [VirusTotal] [Shodan]  [AbuseIPDB]
                                    |           |           |
                                    v           v           v
                             [STIX Bundle] [STIX Bundle] [STIX Bundle]
                                    |           |           |
                                    +-----------+-----------+
                                                |
                                                v
                                      [合并到 OpenCTI]
                                                |
                                                v
                                      [置信度更新]
```

### 步骤：
1. **可观测对象摄入（Observable Ingestion）**：通过订阅源导入或手动输入创建新的 IP/域名/哈希
2. **队列分发（Queue Distribution）**：OpenCTI 将可观测对象发送到富化连接器队列
3. **并行富化（Parallel Enrichment）**：每个连接器查询各自的外部 API
4. **STIX Bundle 生成（STIX Bundle Generation）**：连接器生成包含笔记、标签、关系的 STIX 2.1 Bundle
5. **合并（Merge）**：富化结果合并到可观测对象的知识图谱中
6. **评分（Scoring）**：根据汇总的富化数据更新置信度分数

## 工作流程 2：分析员触发富化

```
[分析员选择可观测对象] --> [手动富化请求] --> [选定的连接器]
         |                                             |
         v                                             v
  [审查结果] <-- [富化仪表板] <-- [结果返回]
         |
         v
  [更新标签/标记] --> [添加到调查]
```

### 步骤：
1. **选择（Selection）**：分析员识别需要额外上下文的可观测对象
2. **连接器选择（Connector Choice）**：选择要运行的特定富化连接器
3. **执行（Execution）**：连接器使用可观测对象值查询外部服务
4. **审查（Review）**：分析员在可观测对象详情页审查富化结果
5. **整理（Curation）**：分析员更新标签、置信度并添加笔记
6. **调查（Investigation）**：将富化的可观测对象链接到正在进行的调查案例

## 工作流程 3：批量富化流水线

```
[STIX 导入] --> [可观测对象提取] --> [批处理队列] --> [限速富化]
                                                              |
                                                              v
                                                    [进度跟踪]
                                                              |
                                                              v
                                                    [富化报告]
```

### 步骤：
1. **批量导入（Bulk Import）**：导入包含数百个可观测对象的 STIX Bundle
2. **提取（Extraction）**：OpenCTI 从导入数据中提取唯一的可观测对象
3. **队列管理（Queue Management）**：可观测对象排队等待富化，并进行速率限制
4. **渐进富化（Progressive Enrichment）**：连接器在遵守 API 速率限制的情况下处理队列
5. **监控（Monitoring）**：通过连接器状态仪表板跟踪富化进度
6. **报告（Reporting）**：生成包含覆盖率统计的富化摘要

## 工作流程 4：富化驱动评分

```
[原始 IOC（分数：0）] --> [VirusTotal] --> [分数 += VT检测数/总数 * 30]
                              |
                              v
                         [AbuseIPDB] --> [分数 += abuse_confidence * 0.3]
                              |
                              v
                         [GreyNoise] --> [分数 += classification_weight]
                              |
                              v
                         [Shodan] --> [分数 += open_ports_risk]
                              |
                              v
                    [最终分数（0-100）] --> [优先级分类]
                              |
                    +---------+---------+
                    |         |         |
                    v         v         v
              [严重]      [高危]      [低危]
              (80-100)   (50-79)    (0-49)
```

### 步骤：
1. **基准（Baseline）**：可观测对象初始置信度分数为 0
2. **VT 评分（VT Score）**：VirusTotal 检测比率贡献最多 30 分
3. **滥用评分（Abuse Score）**：AbuseIPDB 置信度贡献最多 30 分
4. **分类（Classification）**：GreyNoise 恶意/良性分类加减分
5. **暴露（Exposure）**：Shodan 开放端口和已知漏洞数据添加风险分
6. **最终优先级（Final Priority）**：汇总分数决定分析员优先级队列位置

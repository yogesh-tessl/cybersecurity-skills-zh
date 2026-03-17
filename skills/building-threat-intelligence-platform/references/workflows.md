# 威胁情报平台（TIP）架构工作流程

## 工作流程 1：端到端情报流水线
```
[外部订阅源] --> [MISP] --> [OpenCTI] --> [富化（Cortex）] --> [SIEM/TheHive]
    |               |            |                |                      |
    v               v            v                v                      v
OSINT/商业情报   关联分析    知识图谱      VT/Shodan/AbuseIPDB      告警/案例
```

## 工作流程 2：事件到情报的反馈循环
```
[SOC 告警] --> [TheHive 案例] --> [Cortex 分析] --> [IOC 提取]
                                                            |
                                                            v
                                                   [创建 MISP 事件]
                                                            |
                                                            v
                                                   [更新 OpenCTI 知识库]
                                                            |
                                                            v
                                                   [更新检测规则 --> SIEM]
```

## 工作流程 3：平台健康监控
```
[Prometheus/Grafana] --> [组件健康] --> [订阅源状态] --> [故障告警]
                              |                |
                              v                v
                     [ES 集群健康]    [连接器状态]
```

# 标准与框架参考

## 威胁情报平台（TIP）架构标准
- **STIX 2.1**：CTI 表示的原生数据模型
- **TAXII 2.1**：CTI 共享传输协议
- **MITRE ATT&CK**：TTP 映射的技术分类体系
- **Diamond Model**：入侵分析框架
- **Kill Chain**：Lockheed Martin 网络杀伤链，用于攻击阶段跟踪

## 平台组件标准
| 组件 | 协议 | 数据格式 |
|-----------|----------|-------------|
| MISP | REST API | MISP JSON、STIX 2.1 |
| OpenCTI | GraphQL API | STIX 2.1 |
| TheHive | REST API | TheHive JSON |
| Cortex | REST API | Cortex Report JSON |
| Elasticsearch | REST API | JSON |

## 集成标准
- **MISP 同步协议**：通过 API key 认证的 HTTPS 推/拉
- **OpenCTI 连接器**：基于 RabbitMQ 消息队列的异步处理
- **Cortex 分析器**：基于 Docker 的分析器，标准化 I/O
- **SIEM 集成**：Syslog、Kafka、REST API 或基于文件的导出

## 参考资料
- [OpenCTI 架构](https://docs.opencti.io/latest/deployment/overview/)
- [MISP 架构](https://www.misp-project.org/features/)
- [TheHive 文档](https://docs.strangebee.com/)

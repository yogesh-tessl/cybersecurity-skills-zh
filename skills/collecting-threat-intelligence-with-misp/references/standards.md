# 标准与框架参考

## MISP 标准

### MISP 核心格式
- **MISP JSON 格式**：用于实例间同步的原生事件格式
- **MISP Galaxy**：基于集群的知识库，链接到 MITRE ATT&CK、威胁行为者和工具
- **MISP 分类法**：机器可读的标记方案（TLP、PAP、admiralty-scale、OSINT）
- **MISP 警告列表**：已知良好指标列表，用于减少误报（Alexa Top 1M、Office 365 IP）

### STIX 2.1（结构化威胁信息表达式）
- 表示网络威胁情报的标准语言
- MISP 支持 STIX 2.1 bundle 的导入/导出
- 对象类型：指标、恶意软件、威胁行为者、攻击模式、活动、观察数据
- 关系类型：uses（使用）、targets（针对）、attributed-to（归因）、indicates（指示）、mitigates（缓解）

### TAXII 2.1（可信自动化情报信息交换）
- 通过 HTTPS 共享 CTI 的传输协议
- MISP 可以消费 TAXII 推送并作为 TAXII 服务器
- 基于集合的模型：发现、API 根、集合、对象
- 支持通过 added_after、类型、版本进行分页和过滤

## MITRE ATT&CK 集成
- MISP Galaxy 集群直接映射到 ATT&CK 技术（T 编号）
- 事件可以用 ATT&CK 战术标记：初始访问、执行、持久化等
- ATT&CK Navigator 集成，用于可视化技术覆盖范围
- 支持子技术（例如 T1566.001 - 鱼叉式网络钓鱼附件）

## 流量标记协议（TLP）
- **TLP:CLEAR**（原 TLP:WHITE）：无限制披露
- **TLP:GREEN**：在社区内有限披露
- **TLP:AMBER**：在组织内有限披露
- **TLP:AMBER+STRICT**：仅限组织内部
- **TLP:RED**：仅限特定接收者

## 可允许操作协议（PAP）
- **PAP:RED**：仅被动操作（不允许外部查询）
- **PAP:AMBER**：允许主动操作，但不针对基础设施
- **PAP:GREEN**：允许主动操作
- **PAP:CLEAR**：不限制使用

## 参考资料
- [MISP 标准格式 RFC](https://www.misp-standard.org/)
- [STIX 2.1 规范](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [TAXII 2.1 规范](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [TLP 标准](https://www.first.org/tlp/)

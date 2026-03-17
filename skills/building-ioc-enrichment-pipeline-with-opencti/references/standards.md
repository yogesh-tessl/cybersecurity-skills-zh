# 标准与框架参考

## STIX 2.1（OpenCTI 原生数据模型）

### STIX 领域对象（SDO）
- **Indicator**：包含检测模式（STIX patterning、YARA、Sigma）
- **Malware**：表示恶意软件家族和变种
- **Threat Actor**：描述对手组织和个人
- **Campaign**：关联相关入侵活动
- **Attack Pattern**：映射到 MITRE ATT&CK 技术
- **Infrastructure**：表示对手拥有的系统（C2、漏洞利用工具包）
- **Tool**：对手使用的合法软件

### STIX 网络可观测对象（SCO）
- **IPv4-Addr / IPv6-Addr**：网络地址
- **Domain-Name**：DNS 域名
- **URL**：完整 URL 指标
- **StixFile**：文件哈希（MD5、SHA-1、SHA-256）
- **Email-Addr**：电子邮件地址
- **Artifact**：二进制内容（恶意软件样本）
- **Process**：运行中的进程信息
- **Network-Traffic**：网络流数据

### STIX 关系对象（SRO）
- **Relationship**：连接两个 SDO（例如，威胁行为者"使用"恶意软件）
- **Sighting**：记录对指标或恶意软件的观测

## OpenCTI 连接器标准

### 连接器类型
1. **EXTERNAL_IMPORT**：从外部来源导入数据（MISP、TAXII feeds）
2. **INTERNAL_IMPORT_FILE**：解析上传文件（PDF 报告、STIX bundle）
3. **INTERNAL_ENRICHMENT**：用外部数据丰富现有可观测对象
4. **INTERNAL_ANALYSIS**：分析内容以提取指标
5. **STREAM**：实时导出到外部系统（SIEM、SOAR）

### 连接器通信协议
- 连接器通过 RabbitMQ 消息队列通信
- 消息包含 JSON 格式的 STIX 2.1 bundle
- 丰富连接器接收 entity_id 并返回 STIX bundle
- 连接器框架处理限速和重试逻辑

## 丰富服务 API

### VirusTotal v3 API
- 端点：`https://www.virustotal.com/api/v3/`
- 资源：files、urls、domains、ip_addresses
- 速率限制：4 次/分钟（免费版），1000 次/分钟（高级版）
- 返回：检测比率、行为分析、关联关系

### Shodan API
- 端点：`https://api.shodan.io/`
- 资源：host/{ip}、dns/resolve、search
- 返回：开放端口、服务、Banner、漏洞、ASN 信息

### AbuseIPDB v2 API
- 端点：`https://api.abuseipdb.com/api/v2/`
- 资源：check、reports、blacklist
- 返回：滥用置信度评分、总举报数、类别、国家

### GreyNoise v3 API
- 端点：`https://api.greynoise.io/v3/`
- 资源：community/{ip}、noise/context/{ip}
- 返回：分类（benign/malicious/unknown）、RIOT 状态、标签

## MITRE ATT&CK Framework
- OpenCTI 将攻击模式映射到 ATT&CK 技术
- 支持企业版、移动版和 ICS 矩阵
- 技术关联关系支持活动级别分析
- 子技术粒度（例如 T1059.001 - PowerShell）

## 参考资料
- [OpenCTI 文档](https://docs.opencti.io/)
- [STIX 2.1 规范](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [OpenCTI GitHub](https://github.com/OpenCTI-Platform/opencti)
- [OpenCTI 连接器生态](https://docs.opencti.io/latest/deployment/connectors/)
- [VirusTotal API v3](https://docs.virustotal.com/reference/overview)

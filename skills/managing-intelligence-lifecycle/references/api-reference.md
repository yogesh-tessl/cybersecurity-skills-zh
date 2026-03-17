# API 参考：情报生命周期管理

## MITRE ATT&CK STIX/TAXII

| 端点 | 描述 |
|----------|-------------|
| `cti-taxii.mitre.org/stix/collections/` | ATT&CK STIX Bundle 的 TAXII 服务器 |
| `attack.mitre.org/versions/` | ATT&CK 版本历史和变更日志 |

## Recorded Future API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/v2/alert/search` | GET | 按规则和优先级搜索情报告警 |
| `/v2/entity/search` | GET | 搜索威胁行为者、恶意软件和漏洞 |
| `/v2/indicator/search` | GET | 搜索带风险评分的 IOC |

## MISP REST API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/events` | GET/POST | 列出或创建威胁情报事件 |
| `/attributes/restSearch` | POST | 跨所有事件搜索 IOC |
| `/feeds` | GET | 列出已配置的情报 Feed |

## OpenCTI GraphQL API

| 查询 | 描述 |
|-------|-------------|
| `stixCoreObjects` | 查询威胁行为者、恶意软件和活动 |
| `reports` | 列出带置信度分数的情报报告 |
| `indicators` | 使用 STIX 模式匹配查询 IOC |

## 关键库

- **stix2**：创建和解析 STIX 2.1 威胁情报对象
- **taxii2-client**：连接 TAXII 2.1 服务器获取 ATT&CK 数据
- **pymisp**：MISP 威胁情报平台的 Python 客户端
- **requests**：用于 Recorded Future 和自定义 Feed API 的 HTTP 客户端

## 配置

| 变量 | 描述 |
|----------|-------------|
| `MISP_URL` | MISP 实例 URL |
| `MISP_API_KEY` | MISP API 认证密钥 |
| `RF_API_TOKEN` | Recorded Future API Token |
| `OPENCTI_URL` | OpenCTI 平台 URL |
| `OPENCTI_TOKEN` | OpenCTI API Bearer Token |

## 参考资料

- [NIST SP 800-150：CTI 共享指南](https://csrc.nist.gov/publications/detail/sp/800-150/final)
- [FIRST CTI-SIG 成熟度模型](https://www.first.org/global/sigs/cti/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [STIX/TAXII 文档](https://oasis-open.github.io/cti-documentation/)

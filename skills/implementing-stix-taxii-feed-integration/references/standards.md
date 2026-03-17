# 标准与框架参考

## STIX 2.1 标准（OASIS）

### 核心概念
- **STIX Bundle**：STIX 对象的顶级容器（type: "bundle"）
- **STIX ID 格式**：`type--uuid`（例如 `indicator--a1b2c3d4-...`）
- **版本控制**：对象使用 `modified` 时间戳进行版本跟踪
- **置信度**：0-100 分制用于可靠性评估

### STIX 领域对象（SDO）
| 类型 | 用途 | 关键属性 |
|------|---------|---------------|
| attack-pattern | ATT&CK 技术 | name, kill_chain_phases |
| campaign | 相关入侵活动 | name, first_seen, objective |
| identity | 个人/组织 | name, identity_class, sectors |
| indicator | 检测模式 | pattern, pattern_type, valid_from |
| infrastructure | 对手系统 | name, infrastructure_types |
| intrusion-set | 威胁组织 | name, aliases, goals |
| malware | 恶意软件家族 | name, malware_types, is_family |
| note | 分析师注释 | content, object_refs |
| report | CTI 文档 | name, published, object_refs |
| threat-actor | 人类对手 | name, threat_actor_types, roles |
| tool | 合法软件 | name, tool_types |
| vulnerability | CVE/弱点 | name, external_references |

### STIX 模式语言
```
[file:hashes.'SHA-256' = 'abc...']
[ipv4-addr:value = '198.51.100.1']
[domain-name:value = 'malware.example.com']
[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_port = 443]
[process:name = 'cmd.exe' AND process:command_line MATCHES '.*powershell.*']
```

## TAXII 2.1 标准（OASIS）

### 端点
| 端点 | 方法 | 用途 |
|----------|--------|---------|
| /taxii2/ | GET | 服务器发现 |
| /{api-root}/ | GET | API 根信息 |
| /{api-root}/collections/ | GET | 列出集合 |
| /{api-root}/collections/{id}/ | GET | 集合详情 |
| /{api-root}/collections/{id}/objects/ | GET/POST | 获取/添加对象 |
| /{api-root}/collections/{id}/manifest/ | GET | 对象清单 |
| /{api-root}/status/{id}/ | GET | 添加操作状态 |

### HTTP 请求头
- Content-Type: `application/stix+json;version=2.1`
- Accept: `application/taxii+json;version=2.1`

### 分页参数
- `limit`：每次响应的最大对象数
- `next`：下一页的游标
- `added_after`：按时间戳过滤对象

## 标记定义（TLP）
```json
{"definition_type": "tlp", "definition": {"tlp": "clear"}}
{"definition_type": "tlp", "definition": {"tlp": "green"}}
{"definition_type": "tlp", "definition": {"tlp": "amber"}}
{"definition_type": "tlp", "definition": {"tlp": "amber+strict"}}
{"definition_type": "tlp", "definition": {"tlp": "red"}}
```

## 参考资料
- [STIX 2.1 规范](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [TAXII 2.1 规范](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html)
- [CTI 文档](https://oasis-open.github.io/cti-documentation/)

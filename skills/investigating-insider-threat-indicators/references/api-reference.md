# API 参考：调查内部威胁指标

## Splunk REST API（SIEM 查询）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/services/search/jobs` | POST | 提交 SPL 搜索以获取用户活动时间线 |
| `/services/search/jobs/{sid}/results` | GET | 获取 DLP 和访问数据的搜索结果 |
| `/services/saved/searches` | GET | 列出已保存的内部威胁关联搜索 |

## Microsoft Purview DLP API（Graph）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/security/alerts_v2` | GET | 获取 DLP 策略违规告警 |
| `/security/incidents` | GET | 列出含内部威胁分类的事件 |
| `/compliance/ediscovery/cases` | POST | 创建电子证据开示案例用于证据保全 |

## Microsoft Graph（O365 活动）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/auditLogs/signIns` | GET | 查询带位置和设备信息的用户登录日志 |
| `/auditLogs/directoryAudits` | GET | 目录变更审计（角色分配、组变更） |
| `/users/{id}/mailFolders/{id}/messages` | GET | 搜索邮箱中的邮件渗漏 |

## 关键库

- **splunk-sdk**：用于提交 SPL 查询和获取结果的 Python SDK
- **msgraph-sdk**：用于 O365 审计日志和 DLP 告警的 Microsoft Graph API
- **hashlib**（标准库）：SHA-256 哈希用于监管链证据完整性
- **csv**（标准库）：解析导出的 DLP 告警数据和访问日志

## 证据处理

| 函数 | 用途 |
|------|------|
| `hashlib.sha256()` | 生成文件哈希用于监管链日志 |
| `json.dump()` | 序列化带时间戳的证据元数据 |
| `os.path.getsize()` | 记录证据文件大小 |

## 配置

| 变量 | 说明 |
|------|------|
| `SPLUNK_HOST` | 用于 REST API 查询的 Splunk 搜索头 URL |
| `SPLUNK_TOKEN` | 用于 Splunk 认证的 Bearer token |
| `GRAPH_CLIENT_ID` | 用于 Graph API 访问的 Azure AD 应用注册 |
| `GRAPH_TENANT_ID` | Azure AD 租户 ID |

## 参考资料

- [Splunk REST API 参考](https://docs.splunk.com/Documentation/Splunk/latest/RESTREF)
- [Microsoft Purview DLP](https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp)
- [CISA 内部威胁指南](https://www.cisa.gov/topics/physical-security/insider-threat-mitigation)
- [CERT 内部威胁中心](https://insights.sei.cmu.edu/library/common-sense-guide-to-mitigating-insider-threats/)

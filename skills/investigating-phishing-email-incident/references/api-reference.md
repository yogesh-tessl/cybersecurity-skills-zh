# API 参考：调查钓鱼邮件事件

## URLScan.io API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/v1/scan/` | POST | 提交 URL 进行扫描（返回任务 UUID） |
| `/api/v1/result/{uuid}/` | GET | 获取扫描结果，含截图和 DOM |
| `/api/v1/search/?q=domain:example.com` | GET | 搜索某域名的历史扫描记录 |

## VirusTotal API v3

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/v3/urls` | POST | 提交 URL 进行分析 |
| `/api/v3/analyses/{id}` | GET | 获取 URL 分析结果及各引擎判定 |
| `/api/v3/files/{hash}` | GET | 查询文件哈希（MD5/SHA-256）信誉 |
| `/api/v3/files` | POST | 上传文件进行扫描 |

## MalwareBazaar API

| 端点 | 方法 | 说明 |
|------|------|------|
| `https://mb-api.abuse.ch/api/v1/` | POST | 按哈希、标签或签名名称查询 |

## Microsoft Graph（邮件操作）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/v1.0/users/{id}/messages` | GET | 搜索邮箱中的钓鱼邮件副本 |
| `/security/alerts_v2` | GET | 获取 Defender for O365 钓鱼告警 |
| `/security/incidents/{id}` | GET | 获取事件详情及受影响实体 |

## Exchange Online（合规搜索）

| 命令 | 说明 |
|------|------|
| `New-ComplianceSearch` | 按主题/发件人在所有邮箱创建搜索 |
| `Start-ComplianceSearch` | 执行合规搜索 |
| `New-ComplianceSearchAction -Purge` | 清除匹配的邮件（软删除或硬删除） |

## 关键库

- **requests**：用于 URLScan.io、VirusTotal 和 MalwareBazaar API 的 HTTP 客户端
- **email**（标准库）：解析 .eml 文件并提取邮件头、正文和附件
- **hashlib**（标准库）：计算附件分析所需的 MD5/SHA-256 哈希值
- **vt-py**：VirusTotal 官方 Python SDK，用于丰富化查询

## 配置

| 变量 | 说明 |
|------|------|
| `VT_API_KEY` | 用于 URL 和文件哈希查询的 VirusTotal API 密钥 |
| `URLSCAN_API_KEY` | 用于 URL 提交的 URLScan.io API 密钥 |
| `GRAPH_ACCESS_TOKEN` | 用于邮件搜索的 Microsoft Graph Bearer token |

## 参考资料

- [URLScan.io API 文档](https://urlscan.io/docs/api/)
- [VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [MalwareBazaar API](https://bazaar.abuse.ch/api/)
- [Microsoft 合规搜索](https://learn.microsoft.com/en-us/purview/ediscovery-content-search)

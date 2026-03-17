# API 参考：监控暗网来源

## Have I Been Pwned API v3

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v3/breaches` | GET | 列出所有已知数据泄露事件 |
| `/api/v3/breach/{name}` | GET | 获取特定泄露事件的详情 |
| `/api/v3/pasteaccount/{email}` | GET | 在粘贴站点存档中搜索电子邮件 |
| `/api/v3/breachedaccount/{email}` | GET | 检查电子邮件是否出现在泄露事件中 |

## Dehashed API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/search?query=domain:example.com` | GET | 按域名搜索暴露的凭据 |
| `/search?query=email:user@example.com` | GET | 按特定电子邮件地址搜索 |

## Ransomware.live API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/recentvictims` | GET | 列出勒索软件泄露站点的近期受害者 |
| `/groups` | GET | 列出被跟踪的勒索软件组织 |
| `/group/{name}` | GET | 获取特定勒索软件组织的详情 |

## Recorded Future 暗网模块

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/v2/darkweb/search` | GET | 按关键词搜索暗网提及内容 |
| `/v2/credentials/search` | GET | 搜索暴露的凭据 |

## 关键库

- **requests**：用于 HIBP、Dehashed 和 ransomware.live API 的 HTTP 客户端
- **spiderfoot**（CLI）：OSINT 自动化工具，包含暗网模块 `sfp_darkweb`
- **theHarvester**：域名侦察工具，包含泄露数据来源

## 配置

| 变量 | 描述 |
|----------|-------------|
| `HIBP_API_KEY` | Have I Been Pwned API 密钥（域名搜索需付费版） |
| `DEHASHED_API_KEY` | Dehashed API 密钥，用于凭据暴露搜索 |
| `DEHASHED_EMAIL` | Dehashed 账户电子邮件，用于 API 身份验证 |
| `RF_API_TOKEN` | Recorded Future API 令牌，用于暗网模块 |

## 速率限制

| API | 速率限制 |
|-----|------------|
| HIBP | 10 次请求/分钟（付费密钥） |
| Dehashed | 5 次请求/秒 |
| Ransomware.live | 无公开限制（请合理使用） |

## 参考资料

- [Have I Been Pwned API](https://haveibeenpwned.com/API/v3)
- [Dehashed API 文档](https://www.dehashed.com/docs)
- [Ransomware.live](https://www.ransomware.live/)
- [SpiderFoot OSINT](https://github.com/smicallef/spiderfoot)

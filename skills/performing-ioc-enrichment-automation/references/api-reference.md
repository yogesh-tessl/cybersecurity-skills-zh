# API 参考：IOC 丰富化自动化

## VirusTotal API v3

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/v3/ip_addresses/{ip}` | GET | IP 地址信誉和分析统计 |
| `/api/v3/domains/{domain}` | GET | 域名信誉、WHOIS 和 DNS 数据 |
| `/api/v3/files/{hash}` | GET | 含 70+ 个 AV 引擎的文件哈希分析 |
| `/api/v3/urls` | POST | 提交 URL 进行扫描 |

请求头：`x-apikey: <API_KEY>` | 速率限制：每分钟 4 次（免费版），每分钟 500 次（高级版）

## AbuseIPDB API v2

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/v2/check` | GET | 检查 IP 滥用置信度评分 |
| `/api/v2/report` | POST | 举报滥用 IP 地址 |

请求头：`Key: <API_KEY>` | 速率限制：每天 1000 次（免费版）

## Shodan API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/shodan/host/{ip}` | GET | 主机信息：端口、操作系统、漏洞 |
| `/shodan/host/search` | GET | 按查询搜索 Shodan |

参数：`key=<API_KEY>` | 速率限制：每秒 1 次

## GreyNoise Community API

| 端点 | 方法 | 说明 |
|------|------|------|
| `/v3/community/{ip}` | GET | IP 分类（恶意/良性/未知） |

请求头：`key: <API_KEY>`

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | 所有 API 调用的 HTTP 客户端 |
| `vt-py` | >=0.18 | VirusTotal 官方 Python 客户端 |
| `shodan` | >=1.28 | Shodan 官方 Python 客户端 |

## 参考资料

- VirusTotal API 文档：https://docs.virustotal.com/reference/overview
- AbuseIPDB API 文档：https://docs.abuseipdb.com/
- Shodan API 文档：https://developer.shodan.io/api
- GreyNoise 文档：https://docs.greynoise.io/
- URLScan.io API：https://urlscan.io/docs/api/

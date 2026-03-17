# API 参考：OSINT 收集 Agent

## 概述

使用 Shodan、证书透明度日志（crt.sh）、RDAP WHOIS、SecurityTrails 和 GitHub 代码搜索，收集目标域名的开源情报。仅用于授权评估。

## 依赖项

| 包名 | 版本 | 用途 |
|------|------|------|
| shodan | >=1.28 | Shodan API，用于互联网范围的设备搜索 |
| requests | >=2.28 | HTTP API 调用 |

## CLI 用法

```bash
python agent.py --domain example.com --shodan-key <key> --github-token <token> --output report.json
```

## 主要函数

### `search_shodan(api_key, query, max_results)`
在 Shodan 中搜索匹配查询字符串的主机，返回 IP、端口、组织、操作系统和 SSL 证书主题。

### `shodan_host_lookup(api_key, ip_address)`
查找特定 IP 的详细信息，包括开放端口和已知漏洞。

### `query_crtsh(domain)`
通过 crt.sh 查询证书透明度日志，从已颁发的 SSL 证书中发现子域名。

### `whois_lookup(domain)`
使用 RDAP 协议执行 WHOIS 查询，返回注册状态、域名服务器和事件日期。

### `query_securitytrails(api_key, domain)`
查询 SecurityTrails API 获取当前 DNS 记录、历史 DNS 数据和 Alexa 排名。

### `search_github_exposure(query, github_token)`
在 GitHub 上搜索与目标域名相关的暴露凭据、API 密钥或敏感数据。

### `generate_osint_report(domain, subdomains, shodan_results, whois_data, github_results)`
将所有收集的 OSINT 整合为结构化 JSON 报告。

## 外部 API 列表

| API | 端点 | 认证方式 | 用途 |
|-----|------|----------|------|
| Shodan | `api.shodan.io` | API 密钥 | 互联网范围的设备搜索 |
| crt.sh | `https://crt.sh/?q=...&output=json` | 无需认证 | 证书透明度 |
| RDAP | `https://rdap.org/domain/` | 无需认证 | WHOIS 查询 |
| SecurityTrails | `https://api.securitytrails.com/v1/` | API 密钥 | DNS 历史 |
| GitHub | `https://api.github.com/search/code` | Token | 代码搜索（查找暴露信息） |

# API 参考：外部侦察 OSINT 代理

## 概述

使用被动 OSINT 映射组织的外部攻击面：证书透明度、DNS 记录、Shodan、邮件安全检查、Web 技术指纹识别和 GitHub 泄露检测。仅适用于授权评估。

## 依赖

| 包 | 版本 | 用途 |
|----|------|------|
| shodan | >=1.28 | Shodan API 用于主机发现 |
| requests | >=2.28 | HTTP API 调用 |

## CLI 用法

```bash
python agent.py --domain example.com --org "Example Corp" --shodan-key <key> \
  --github-token <token> --output recon.json
```

## 关键函数

### `enumerate_subdomains_crtsh(domain)`
通过 crt.sh JSON API 从证书透明度日志中发现子域名。

### `enumerate_dns_records(domain)`
使用 Google DNS-over-HTTPS API 查询 A、AAAA、MX、NS、TXT、CNAME、SOA 记录。

### `shodan_org_search(api_key, org_name, max_results)`
在 Shodan 中搜索属于指定组织名称的主机。

### `check_email_security(domain)`
检查 SPF 和 DMARC DNS 记录以评估邮件安全状况。

### `check_web_technologies(domain)`
从 HTTP 响应标头（Server、X-Powered-By）识别 Web 服务器技术。

### `search_github_leaks(domain, github_token)`
在 GitHub 代码中搜索与目标相关的泄露密码、API 密钥和 Secret。

### `generate_recon_report(...)`
将所有 OSINT 发现结果整合为结构化 JSON 报告。

## 使用的外部 API

| API | 端点 | 认证 | 用途 |
|-----|------|------|------|
| crt.sh | `https://crt.sh/?q=...&output=json` | 无 | 证书透明度 |
| Google DNS | `https://dns.google/resolve` | 无 | DNS 记录查询 |
| Shodan | `api.shodan.io` | API 密钥 | 主机/服务发现 |
| GitHub | `https://api.github.com/search/code` | Token | 代码泄露搜索 |

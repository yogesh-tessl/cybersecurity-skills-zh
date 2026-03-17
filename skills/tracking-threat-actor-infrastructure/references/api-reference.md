# API 参考：追踪威胁行为者基础设施

## 关联分析技术

| 技术 | 数据来源 | 发现内容 |
|-----------|--------|-----------|
| 被动 DNS | DNS 解析器 | 同一 IP 上的域名、历史映射关系 |
| 反向 WHOIS | 注册商数据 | 同一注册人的域名 |
| SSL 证书 | CT 日志、直连 | 共享证书、SAN、签发机构 |
| Shodan/Censys | 互联网扫描 | 开放端口、服务、标识信息 |
| HTTP 指纹 | 服务器响应 | 响应体哈希、头部、favicon |
| JARM/JA3S | TLS 握手 | C2 框架识别 |

## API 端点

| 服务 | 端点 | 认证方式 |
|---------|----------|------|
| Shodan 主机 | `GET /shodan/host/{ip}?key=` | API 密钥 |
| VirusTotal IP | `GET /api/v3/ip-addresses/{ip}` | x-apikey 头部 |
| VirusTotal 域名 | `GET /api/v3/domains/{domain}` | x-apikey 头部 |
| SecurityTrails | `GET /v1/domain/{d}/subdomains` | APIKEY 头部 |
| RDAP WHOIS | `GET https://rdap.org/domain/{d}` | 无需认证 |

## 网络指纹技术

| 方法 | 工具 | 描述 |
|--------|------|-------------|
| JARM | jarm.py | 主动 TLS 服务器指纹 |
| JA3S | Zeek/Wireshark | 被动 TLS Server Hello 哈希 |
| Favicon 哈希 | Shodan `http.favicon.hash` | favicon.ico 的 mmh3 哈希 |
| HTTP 响应体哈希 | SHA-256 | 响应内容指纹 |
| 服务器标识 | HTTP Server 头部 | 软件识别 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | 查询 Shodan/VT API |
| `ssl` | stdlib | TLS 证书检索 |
| `socket` | stdlib | DNS 解析、网络连接 |
| `hashlib` | stdlib | 证书/内容指纹计算 |

## 参考资料

- Shodan API: https://developer.shodan.io/api
- VirusTotal API v3: https://docs.virustotal.com/reference/overview
- Certificate Transparency: https://certificate.transparency.dev/
- JARM: https://github.com/salesforce/jarm

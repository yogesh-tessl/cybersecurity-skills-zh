# API 参考：执行 DNS 枚举和区域传输

## dnspython 库

| 函数/类 | 描述 |
|---------|------|
| `dns.resolver.resolve(domain, rdtype)` | 按类型查询 DNS 记录 |
| `dns.zone.from_xfr(xfr_response)` | 解析区域传输响应 |
| `dns.query.xfr(nameserver, domain)` | 执行 AXFR 区域传输 |
| `dns.rdatatype.to_text(rdtype)` | 将记录类型转换为字符串 |
| `dns.resolver.Resolver()` | 自定义超时设置的解析器 |

## DNS 记录类型

| 类型 | 描述 |
|------|------|
| A | IPv4 地址记录 |
| AAAA | IPv6 地址记录 |
| MX | 邮件交换服务器 |
| NS | 权威名称服务器 |
| TXT | 文本记录（SPF、DKIM、DMARC） |
| SOA | 起始授权机构 |
| CNAME | 规范名称别名 |
| SRV | 服务位置记录 |
| CAA | 证书颁发机构授权 |
| AXFR | 完整区域传输请求 |

## 邮件安全记录

| 记录 | 位置 | 描述 |
|------|------|------|
| SPF | `domain TXT` | 授权邮件发送方 IP |
| DMARC | `_dmarc.domain TXT` | 邮件认证策略 |
| DKIM | `selector._domainkey.domain TXT` | 邮件签名公钥 |

## 主要库

- **dnspython**（`pip install dnspython`）：Python 全功能 DNS 工具包
- **python-nmap**（可选）：DNS 服务的网络端口扫描
- **sublist3r**（可选）：使用搜索引擎进行子域名枚举

## 配置

| 变量 | 描述 |
|------|------|
| 目标域名 | 已授权的枚举目标域名 |
| 解析器超时 | DNS 查询超时（默认 3 秒） |
| 字典 | 子域名暴力枚举词典 |

## 常用子域名字典

| 来源 | 描述 |
|------|------|
| SecLists DNS | `Discovery/DNS/subdomains-top1million-5000.txt` |
| Assetnote | Assetnote 的 Best-DNS-Wordlist |
| 自定义 | 特定行业的子域名模式 |

## 参考资料

- dnspython 文档：https://dnspython.readthedocs.io/
- OWASP DNS 枚举：https://owasp.org/www-community/attacks/DNS_Enumeration
- SecLists：https://github.com/danielmiessler/SecLists
- Amass OWASP：https://github.com/owasp-amass/amass

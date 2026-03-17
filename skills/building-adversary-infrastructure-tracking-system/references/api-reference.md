# API 参考：对手基础设施追踪

## crt.sh（证书透明度）
```
GET https://crt.sh/?q=%.example.com&output=json
```
| 字段 | 描述 |
|-------|-------------|
| `issuer_name` | 证书颁发机构 |
| `name_value` | SAN / 通用名称 |
| `serial_number` | 证书序列号 |
| `not_before` / `not_after` | 有效期 |

## URLhaus API
```
POST https://urlhaus-api.abuse.ch/v1/host/
Body: host=example.com
```
返回托管在该域名上的恶意 URL。

## ThreatFox API
```
POST https://threatfox-api.abuse.ch/api/v1/
Body: {"query": "search_ioc", "search_term": "1.2.3.4"}
```
| 字段 | 描述 |
|-------|-------------|
| `ioc` | IOC 值 |
| `threat_type` | botnet_cc、payload_delivery 等 |
| `malware` | 关联的恶意软件家族 |
| `tags` | IOC 标签 |

## 枢纽技术
| 枢纽 | 方法 |
|-------|--------|
| 证书 SAN | crt.sh 通配符搜索 |
| 共享 IP | PassiveTotal、VirusTotal |
| WHOIS 注册人 | WHOIS 历史 |
| DNS 历史 | 被动 DNS（Farsight、CIRCL） |
| JARM 指纹 | TLS 服务器指纹识别 |
| HTTP 响应哈希 | Favicon 哈希、正文哈希 |

## 基础设施关系
| 边类型 | 描述 |
|-----------|-------------|
| shared_certificate | 不同主机上相同的 TLS 证书 |
| shared_ip | 同一 IP 上的多个域名 |
| shared_registrant | 相同的 WHOIS 注册人 |
| shared_nameserver | 相同的 NS 记录 |

## MITRE ATT&CK
- T1583 - 获取基础设施
- T1584 - 攻陷基础设施

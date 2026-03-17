# API 参考 — 使用 Shodan 执行 IP 声誉分析

## 使用的库
- **shodan**：Shodan API 客户端，用于 IP 主机查询、端口扫描和漏洞数据
- **requests**：HTTP 客户端，用于 AbuseIPDB API 声誉检查

## CLI 接口

```
python agent.py --shodan-key <key> [--abuseipdb-key <key>] lookup --ip <ip>
python agent.py --shodan-key <key> [--abuseipdb-key <key>] bulk --ips <ip1> <ip2>
```

## 核心函数

### `shodan_host_lookup(api_key, ip)` — Shodan 主机详情
- `shodan.Shodan(api_key)` / `api.host(ip)`
- 返回：组织、ASN、ISP、国家、开放端口、漏洞、服务

### `abuseipdb_check(api_key, ip, max_age_days)` — AbuseIPDB 声誉
- `GET https://api.abuseipdb.com/api/v2/check`
- 返回：滥用置信度（0-100）、举报总数、是否为 Tor

### `bulk_reputation(shodan_key, ips, abuseipdb_key)` — 多 IP 分析与风险评分

## 风险分类
| 风险等级 | 判定标准 |
|------|---------|
| 严重 | 滥用评分 >= 80 或 >= 3 个已知漏洞 |
| 高危 | 滥用评分 >= 50 或 >= 1 个已知漏洞 |
| 中危 | 滥用评分 >= 20 |
| 低危 | 低于上述阈值 |

## 依赖
```
pip install shodan requests
```

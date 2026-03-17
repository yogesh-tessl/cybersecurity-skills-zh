# API 参考：DNS 外泄检测工具

## 香农熵计算

### Python 实现
```python
import math
from collections import Counter

def shannon_entropy(text):
    counter = Counter(text.lower())
    length = len(text)
    return -sum((c/length) * math.log2(c/length) for c in counter.values())
```

### 阈值参考
| 熵值 | 分类 |
|---------|---------------|
| < 2.5 | 正常域名（如 "google"） |
| 2.5 - 3.5 | 边界值（需监控） |
| > 3.5 | 可疑（可能是 DGA/隧道） |
| > 4.0 | 高置信度恶意 |

## Splunk DNS 查询

### 隧道检测
```spl
index=dns sourcetype="stream:dns"
| eval subdomain_len=len(mvindex(split(query,"."),0))
| where subdomain_len > 50
| stats count by registered_domain, src_ip
```

### DGA 检测
```spl
index=dns
| eval sld=mvindex(split(query,"."), -2)
| where len(sld) > 12
| stats count, dc(query) AS unique by src_ip
```

### 查询量异常
```spl
index=dns earliest=-24h
| bin _time span=1h
| stats count AS queries by src_ip, _time
| eventstats avg(queries) AS avg_q, stdev(queries) AS stdev_q by src_ip
| eval z_score=(queries - avg_q) / stdev_q
| where z_score > 3
```

### TXT 记录滥用
```spl
index=dns query_type="TXT"
| stats count AS txt_queries by src_ip
| where txt_queries > 100
```

## Zeek DNS 日志格式

### 日志字段（dns.log）
| 列 | 字段 | 说明 |
|--------|-------|-------------|
| 0 | ts | 时间戳 |
| 2 | id.orig_h | 源 IP |
| 4 | id.resp_h | DNS 服务器 IP |
| 9 | query | 查询域名 |
| 13 | qtype_name | 查询类型（A、TXT、CNAME） |
| 15 | rcode_name | 响应码 |
| 21 | answers | 响应答案 |

### Zeek CLI 分析
```bash
cat dns.log | zeek-cut query qtype_name id.orig_h | sort | uniq -c | sort -rn
```

## DNS 隧道工具（检测特征）

| 工具 | DNS 模式 |
|------|-------------|
| iodine | `*.pirate.sea`（TXT/NULL 记录） |
| dnscat2 | 查询中的 `*.dnscat.` 前缀 |
| dns2tcp | `*.dns2tcp.` 模式 |
| Cobalt Strike DNS | 含编码载荷的周期性 TXT 查询 |

## 被动 DNS 查询 API

### Farsight DNSDB
```bash
curl -H "X-API-Key: $KEY" \
  "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/evil.com/A"
```

### VirusTotal 域名解析
```bash
curl -H "x-apikey: $KEY" \
  "https://www.virustotal.com/api/v3/domains/evil.com/resolutions"
```

## Cisco Umbrella（OpenDNS）Investigate API

### 域名分类
```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://investigate.api.umbrella.com/domains/categorization/evil.com"
```

### 安全信息
```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://investigate.api.umbrella.com/security/name/evil.com"
```

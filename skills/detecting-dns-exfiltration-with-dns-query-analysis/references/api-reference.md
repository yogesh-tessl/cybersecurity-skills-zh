# API 参考：检测 DNS 渗出

## 香农熵计算

```python
import math
from collections import Counter

def entropy(text):
    freq = Counter(text)
    length = len(text)
    return -sum((c/length) * math.log2(c/length) for c in freq.values())

# 正常子域名：熵值约 2.5-3.0
# 编码数据：熵值 >3.5-4.0
```

## 检测阈值

| 指标 | 正常 | 可疑 |
|--------|--------|------------|
| 子域名熵值 | < 3.0 | > 3.5 |
| 子域名长度 | < 20 字符 | > 40 字符 |
| TXT 记录比例 | < 5% | > 30% |
| 单域名查询数 | < 50/小时 | > 100/小时 |

## Zeek dns.log 字段

```
#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id
        query qclass qclass_name qtype qtype_name rcode rcode_name
```

## DNS 隧道工具

| 工具 | 协议 | 指标 |
|------|----------|------------|
| iodine | TXT/NULL/CNAME | 编码子域名，高查询量 |
| dnscat2 | TXT/CNAME | Base32/Base64 子域名 |
| dns2tcp | TXT | 长 TXT 响应 |

## Splunk SPL 检测

```spl
index=dns
| eval subdomain=replace(query, "\.[^.]+\.[^.]+$", "")
| eval entropy=...
| where len(subdomain) > 40 AND query_count > 100
| stats count by query, src_ip
```

## Suricata DNS 规则

```
alert dns any any -> any 53 (msg:"DNS Tunnel - Long Query"; \
  dns.query; content:"."; offset:50; sid:2000001;)
```

## CLI 用法

```bash
python agent.py --dns-log dns.log --format zeek
python agent.py --dns-log dns.log --entropy-threshold 3.8 --length-threshold 50
```

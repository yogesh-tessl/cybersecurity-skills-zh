# DNS 渗出检测参考

## Zeek dns.log 字段参考（TSV 格式）

| 字段 | 类型 | 描述 |
|-------|------|-------------|
| `ts` | time | DNS 请求时间戳 |
| `uid` | string | 唯一连接标识符 |
| `id.orig_h` | addr | 源 IP 地址 |
| `id.orig_p` | port | 源端口 |
| `id.resp_h` | addr | 目标 IP（DNS 服务器） |
| `id.resp_p` | port | 目标端口（通常为 53） |
| `proto` | enum | 传输协议（udp/tcp） |
| `trans_id` | count | DNS 事务 ID |
| `rtt` | interval | 往返时间 |
| `query` | string | 查询的域名 |
| `qclass` | count | 查询类别值 |
| `qclass_name` | string | 查询类别名称（C_INTERNET） |
| `qtype` | count | 查询类型值 |
| `qtype_name` | string | 查询类型名称（A、AAAA、TXT、MX、CNAME、NULL） |
| `rcode` | count | 响应代码值 |
| `rcode_name` | string | 响应代码名称（NOERROR、NXDOMAIN、SERVFAIL） |
| `AA` | bool | 权威应答标志 |
| `TC` | bool | 截断标志 |
| `RD` | bool | 期望递归标志 |
| `RA` | bool | 递归可用标志 |
| `Z` | count | 保留字段 |
| `answers` | vector | 资源记录应答 |
| `TTLs` | vector | 应答 RR 的 TTL 值 |
| `rejected` | bool | 查询是否被拒绝 |

## zeek-cut 用法

```bash
# 从 dns.log 提取特定字段
cat dns.log | zeek-cut ts id.orig_h query qtype_name answers

# 过滤 TXT 查询（DNS 隧道中常见）
cat dns.log | zeek-cut query qtype_name | grep TXT

# 按域名统计查询数
cat dns.log | zeek-cut query | rev | cut -d. -f1-2 | rev | sort | uniq -c | sort -rn
```

## RITA 信标检测

```bash
# 将 Zeek 日志导入 RITA
rita import /opt/zeek/logs/current rita-dataset

# 分析信标行为
rita show-beacons rita-dataset

# 显示 DNS 隧道指标
rita show-dns rita-dataset

# HTML 报告
rita html-report rita-dataset /var/www/html/rita-report
```

## Suricata DNS 渗出规则

```
# 检测长 DNS 查询（潜在隧道）
alert dns any any -> any any (msg:"Possible DNS tunneling - long query"; \
  dns.query; content:"|00|"; byte_test:1,>,50,0,relative; \
  sid:1000001; rev:1;)

# 检测对异常域名的 TXT 记录查询
alert dns any any -> any any (msg:"Suspicious DNS TXT query"; \
  dns_query; pcre:"/^[a-z0-9]{30,}\./i"; sid:1000002; rev:1;)
```

## Splunk SPL 检测 DNS 渗出

```spl
index=zeek sourcetype=zeek_dns
| eval subdomain_len=len(mvindex(split(query, "."), 0))
| where subdomain_len > 50
| stats count dc(query) as unique_queries by "id.orig_h" query
| where unique_queries > 100
| sort -unique_queries
```

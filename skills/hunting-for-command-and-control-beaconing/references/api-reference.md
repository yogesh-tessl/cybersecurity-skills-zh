# C2 信标狩猎——API 参考

## Zeek 日志文件

### conn.log 字段
| 索引 | 字段 | C2 关联性 |
|------|------|----------|
| 0 | ts | 时序分析 |
| 2 | id.orig_h | 内网主机 |
| 4 | id.resp_h | C2 服务器 |
| 5 | id.resp_p | C2 端口 |
| 8 | duration | 时长较大表示持久性 C2 |
| 9 | orig_bytes | 上传大小 |
| 10 | resp_bytes | 下载大小 |

### dns.log 字段
| 索引 | 字段 | C2 关联性 |
|------|------|----------|
| 0 | ts | 查询时序 |
| 2 | id.orig_h | 发起查询的主机 |
| 9 | query | 查询的域名 |
| 11 | answers | 解析结果 |
| 14 | qtype_name | 查询类型（TXT = 隧道） |

### http.log 字段
| 索引 | 字段 | C2 关联性 |
|------|------|----------|
| 8 | host | C2 域名 |
| 9 | uri | C2 路径 |
| 12 | user_agent | 识别 C2 框架 |
| 13 | request_body_len | 上传大小 |
| 14 | response_body_len | 下载大小 |

## C2 框架签名

| 框架 | User-Agent | URI 模式 | 默认端口 |
|------|-----------|---------|---------|
| Cobalt Strike | Mozilla/5.0 | /submit.php, /activity | 443 |
| Metasploit | （可变） | /随机 4-8 字符 | 4444 |
| Empire | Mozilla/5.0 | /login/process.php | 443 |
| Sliver | （自定义） | /随机 UUID | 443 |

## DNS 隧道指标

| 指标 | 模式 |
|------|------|
| 超长子域名 | `[a-z0-9]{30,}\.domain\.com` |
| 高频查询 | 对单个域名每小时查询 > 100 次 |
| TXT 记录查询 | 异常大量的 TXT 查询 |
| 高熵值 | 子域名的 Shannon 熵 > 3.5 |

## JA3/JA3S TLS 指纹

### JA3 哈希（客户端）
```bash
# Zeek ssl.log 字段：ja3
# 已知 C2 JA3 哈希：
# Cobalt Strike: 72a589da586844d7f0818ce684948eea
# Metasploit: 多种变体
```

## 威胁情报 Feeds

### Abuse.ch ThreatFox
```http
POST https://threatfox-api.abuse.ch/api/v1/
Content-Type: application/json

{"query": "search_ioc", "search_term": "1.2.3.4"}
```

### OTX AlienVault
```http
GET https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general
X-OTX-API-KEY: {key}
```

## RITA 信标分析
```bash
rita import /path/to/zeek/logs my_dataset
rita show-beacons my_dataset
rita show-long-connections my_dataset
rita show-dns-fqdn-pairs my_dataset
```

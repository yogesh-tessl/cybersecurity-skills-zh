# 数据外泄检测——API 参考

## 外泄方法（MITRE ATT&CK）

| 技术 | ID | 描述 |
|------|----|------|
| 通过 C2 通道外泄 | T1041 | 利用现有 C2 通道 |
| 通过替代协议外泄 | T1048 | DNS、ICMP 等 |
| 通过 Web 服务外泄 | T1567 | 云存储 |
| 自动化外泄 | T1020 | 脚本化传输 |

## DNS 外泄指标

| 指标 | 阈值 |
|------|------|
| Shannon 熵值 | > 3.5 |
| 子域名长度 | > 40 字符 |
| 每域名查询量 | > 100 次/小时 |
| TXT 记录响应大小 | > 500 字节 |

## Zeek 日志字段

### conn.log
| 字段 | 描述 |
|------|------|
| `ts` | 时间戳 |
| `id.orig_h` | 源 IP |
| `id.resp_h` | 目标 IP |
| `orig_bytes` | 源端发送字节数 |
| `resp_bytes` | 目标端发送字节数 |

### dns.log
| 字段 | 描述 |
|------|------|
| `query` | DNS 查询名称 |
| `qtype_name` | 查询类型（A、TXT 等） |
| `answers` | 响应答案 |

## Python 库

| 库 | 用途 |
|----|------|
| `csv` | 解析 Zeek TSV 日志 |
| `math` | Shannon 熵计算 |
| `collections.defaultdict` | 聚合统计数据 |
| `dpkt` | PCAP 解析 |
| `scapy` | 数据包级分析 |

## Shannon 熵公式

```
H(X) = -sum(p(x) * log2(p(x)))
```
正常域名：H < 3.0，外泄编码数据：H > 3.5

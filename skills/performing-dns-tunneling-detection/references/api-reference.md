# API 参考：DNS 隧道检测

## scapy（DNS 数据包分析）

```python
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, sniff

# 从 PCAP 文件读取
packets = rdpcap("traffic.pcap")
for pkt in packets:
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode()
        qtype = pkt[DNSQR].qtype  # 1=A, 16=TXT, 28=AAAA

# 实时抓包
def dns_callback(pkt):
    if pkt.haslayer(DNSQR):
        print(pkt[DNSQR].qname)

sniff(filter="udp port 53", prn=dns_callback, count=100)
```

## 香农熵（Shannon Entropy）计算

```python
import math
from collections import Counter

def shannon_entropy(data):
    counter = Counter(data)
    length = len(data)
    return -sum((c/length) * math.log2(c/length)
                for c in counter.values())

# 正常域名：~2.5-3.5 bits
# DNS 隧道：~4.0-5.0 bits
```

## DNS 隧道检测指标

| 指标 | 阈值 | 说明 |
|------|------|------|
| 子域名熵 | > 3.8 | 编码/加密数据 |
| 查询长度 | > 50 字符 | 子域名中携带载荷 |
| TXT 查询/域名 | > 20 次/小时 | 数据通道 |
| 唯一子域名数 | > 50 个/父域名 | 编码会话 |
| 数字比例 | > 0.4 | Base64/十六进制编码 |

## 常见 DNS 隧道工具

| 工具 | 编码方式 | 记录类型 |
|------|---------|---------|
| iodine | Base128 | NULL, TXT, CNAME |
| dnscat2 | 十六进制/CNAME | TXT, MX, CNAME |
| dns2tcp | Base64 | TXT, KEY |

### 参考资料

- scapy: https://scapy.readthedocs.io/en/latest/
- DNS 隧道检测: https://www.sans.org/white-papers/dns-tunneling/
- iodine: https://github.com/yarrick/iodine

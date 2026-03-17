# API 参考：数据包注入攻击

## Scapy Python API

```python
from scapy.all import IP, TCP, UDP, ICMP, Raw, sr1, send

# 构造并发送 TCP SYN
pkt = IP(dst="10.10.20.10") / TCP(dport=80, flags="S")
resp = sr1(pkt, timeout=2, verbose=0)

# 发送而不等待响应
send(pkt, verbose=0)

# 分片数据包
from scapy.all import fragment
frags = fragment(IP(dst="10.10.20.10") / ICMP() / Raw(load="X"*65500))
send(frags, verbose=0)
```

## Scapy 数据包层

| 层 | 字段 | 示例 |
|----|------|------|
| `IP` | src, dst, ttl, flags, frag | `IP(dst="10.0.0.1", ttl=64)` |
| `TCP` | sport, dport, flags, seq, ack | `TCP(dport=80, flags="S")` |
| `UDP` | sport, dport | `UDP(dport=53)` |
| `ICMP` | type, code | `ICMP(type=8)` |
| `DNS` | qd, rd | `DNS(rd=1, qd=DNSQR(qname="test.com"))` |

## TCP 标志位值

| 标志 | 值 | 描述 |
|------|----|------|
| S | SYN | 连接发起 |
| A | ACK | 确认 |
| F | FIN | 连接终止 |
| R | RST | 连接重置 |
| P | PSH | 推送数据 |
| U | URG | 紧急指针 |

## hping3 CLI

| 命令 | 描述 |
|------|------|
| `hping3 -S -p 80 <target>` | 发送 SYN 数据包 |
| `hping3 -S --flood -c 100 <target>` | 有限 SYN 泛洪测试 |
| `hping3 -S -p 80 -w 0 <target>` | 零窗口测试 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `scapy` | >=2.5 | 数据包构造、发送和接收 |

## 参考资料

- Scapy 文档：https://scapy.readthedocs.io/
- hping3：http://www.hping.org/
- Nping（Nmap）：https://nmap.org/nping/
- tcpreplay：https://tcpreplay.appneta.com/

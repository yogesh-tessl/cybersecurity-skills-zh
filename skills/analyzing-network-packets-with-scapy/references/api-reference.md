# Scapy 网络数据包分析 API 参考

## 核心 Scapy 函数

### 读取数据包
```python
from scapy.all import rdpcap, sniff, wrpcap

# 读取 pcap 文件
packets = rdpcap("capture.pcap")

# 使用 BPF 过滤器实时嗅探（需要 root 权限）
packets = sniff(filter="tcp port 80", count=100, iface="eth0")

# 将数据包写入 pcap
wrpcap("output.pcap", packets)
```

### 数据包层访问
```python
from scapy.all import IP, TCP, UDP, DNS, DNSQR, ICMP

pkt = packets[0]
pkt.haslayer(IP)        # 检查层是否存在
pkt[IP].src             # 源 IP
pkt[IP].dst             # 目标 IP
pkt[TCP].sport          # 源端口
pkt[TCP].dport          # 目标端口
pkt[TCP].flags          # TCP 标志位：S, SA, A, FA, R, PA
pkt[DNS].qd.qname       # DNS 查询名称
pkt[ICMP].type          # ICMP 类型（8=回显请求, 0=回显应答）
```

### 数据包构造
```python
from scapy.all import IP, TCP, sr1, send

# SYN 探测（仅限授权测试）
syn = IP(dst="192.168.1.1") / TCP(dport=80, flags="S")
response = sr1(syn, timeout=2, verbose=0)

# ICMP ping
ping = IP(dst="192.168.1.1") / ICMP()
send(ping, verbose=0)

# 自定义 DNS 查询
dns = IP(dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
```

## 协议字段参考

### TCP 标志位
| 标志 | 值 | 含义 |
|------|-------|---------|
| S | 0x02 | SYN |
| SA | 0x12 | SYN-ACK |
| A | 0x10 | ACK |
| F | 0x01 | FIN |
| R | 0x04 | RST |
| P | 0x08 | PSH |

### ICMP 类型
| 类型 | 含义 |
|------|---------|
| 0 | 回显应答（Echo Reply） |
| 3 | 目标不可达（Destination Unreachable） |
| 8 | 回显请求（Echo Request） |
| 11 | 超时（Time Exceeded） |

## BPF 过滤器语法
```
tcp port 443              # 端口 443 的 TCP 流量
host 10.0.0.1             # 到/来自该 IP 的所有流量
src net 192.168.0.0/24    # 来自子网的源流量
udp and port 53           # DNS 流量
tcp[tcpflags] & tcp-syn != 0  # 仅 SYN 数据包
```

## CLI 用法

```bash
# 分析 pcap 文件中的异常
python agent.py --pcap capture.pcap --output report.json

# 自定义阈值
python agent.py --pcap traffic.pcapng --syn-threshold 50 --dns-length 30

# 端口扫描检测灵敏度
python agent.py --pcap scan.pcap --scan-threshold 10
```

# API 参考：C2 通信分析工具

## Scapy - Python 数据包分析库

### 读取 PCAP
```python
from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR
packets = rdpcap("capture.pcap")
```

### 过滤数据包
```python
# TCP SYN 数据包（连接发起）
syn_pkts = [p for p in packets if TCP in p and (p[TCP].flags & 0x02)]

# DNS 查询
dns_pkts = [p for p in packets if DNS in p and p[DNS].qr == 0]

# 访问字段
pkt[IP].src        # 源 IP
pkt[IP].dst        # 目标 IP
pkt[TCP].sport     # 源端口
pkt[TCP].dport     # 目标端口
pkt[TCP].flags     # TCP 标志（0x02 = SYN）
float(pkt.time)    # 数据包时间戳
```

## dpkt - Python 数据包解析库

### 读取 PCAP
```python
import dpkt
with open("capture.pcap", "rb") as f:
    pcap = dpkt.pcap.Reader(f)
    for timestamp, buf in pcap:
        eth = dpkt.ethernet.Ethernet(buf)
        ip = eth.data
        tcp = ip.data
```

### HTTP 请求解析
```python
http = dpkt.http.Request(tcp.data)
http.method     # GET, POST
http.uri        # /path
http.headers    # 请求头字典
http.body       # POST 正文
```

## tshark - 命令行 Wireshark

### Beacon 分析
```bash
tshark -r capture.pcap -T fields -e ip.dst -e tcp.dstport -e frame.time_epoch \
  -Y "tcp.flags.syn==1" > syn_times.csv
```

### HTTP 提取
```bash
tshark -r capture.pcap -Y "http.request" -T fields \
  -e http.request.method -e http.host -e http.request.uri -e http.user_agent
```

### DNS 提取
```bash
tshark -r capture.pcap -Y "dns.qr==0" -T fields \
  -e dns.qry.name -e dns.qry.type -e ip.src
```

### JA3 TLS 指纹
```bash
tshark -r capture.pcap -Y "tls.handshake.type==1" -T fields \
  -e ip.src -e tls.handshake.ja3
```

## CobaltStrikeParser - Beacon 配置提取

### 用法
```python
from cobalt_strike_parser import BeaconConfig
config = BeaconConfig.from_file("beacon.bin")
for key, value in config.items():
    print(f"{key}: {value}")
```

### 关键配置字段
| 字段 | 说明 |
|-------|-------------|
| `BeaconType` | HTTP, HTTPS, DNS, SMB |
| `C2Server` | 主 C2 URL |
| `SleepTime` | Beacon 间隔（毫秒） |
| `Jitter` | 抖动百分比 |
| `UserAgent` | HTTP User-Agent 字符串 |
| `Watermark` | 许可证水印 ID |

## Suricata - 网络 IDS 规则

### 规则语法
```
alert <proto> <src> <port> -> <dst> <port> (msg:""; <options>; sid:N; rev:N;)
```

### 关键关键词
| 关键词 | 用途 |
|---------|---------|
| `http.method` | 匹配 HTTP 方法 |
| `http.uri` | 匹配请求 URI |
| `http.header` | 匹配请求头内容 |
| `ja3.hash` | 匹配 JA3 TLS 指纹 |
| `dns.query` | 匹配 DNS 查询名称 |
| `tls.cert_subject` | 匹配 TLS 证书 CN |
| `threshold` | 基于速率的检测 |

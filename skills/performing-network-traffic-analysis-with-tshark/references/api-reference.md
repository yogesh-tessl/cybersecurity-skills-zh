# 使用 TShark 进行网络流量分析 API 参考

## TShark CLI 命令

```bash
# 协议层级统计
tshark -r capture.pcap -q -z io,phs

# IP 会话统计
tshark -r capture.pcap -q -z conv,ip

# TCP 会话统计
tshark -r capture.pcap -q -z conv,tcp

# 提取特定字段
tshark -r capture.pcap -T fields -e ip.src -e ip.dst -e tcp.dstport

# DNS 查询提取
tshark -r capture.pcap -Y "dns.qry.name" -T fields -e dns.qry.name -e dns.qry.type

# HTTP 请求
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri

# 仅 SYN 数据包（端口扫描检测）
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport

# 跟踪 TCP 流
tshark -r capture.pcap -z follow,tcp,ascii,0

# 导出对象（HTTP 文件）
tshark -r capture.pcap --export-objects http,/tmp/exported/

# 实时捕获
tshark -i eth0 -c 1000 -w output.pcap
```

## PyShark Python API

```python
import pyshark

# 读取 PCAP 文件
cap = pyshark.FileCapture("capture.pcap")
for pkt in cap:
    print(pkt.ip.src, pkt.ip.dst)

# 带显示过滤器的实时捕获
cap = pyshark.LiveCapture(interface="eth0", display_filter="http")
cap.sniff(timeout=30)

# 访问数据包层
for pkt in cap:
    if hasattr(pkt, "dns"):
        print(pkt.dns.qry_name)
    if hasattr(pkt, "http"):
        print(pkt.http.host, pkt.http.request_uri)

# BPF 捕获过滤器
cap = pyshark.LiveCapture(interface="eth0", bpf_filter="port 53")
```

## 常用显示过滤器

| 过滤器 | 用途 |
|--------|------|
| `dns.qry.name` | DNS 查询 |
| `http.request` | HTTP 请求 |
| `tcp.flags.syn==1 && tcp.flags.ack==0` | SYN 扫描 |
| `tls.handshake.type==1` | TLS Client Hello |
| `ip.addr==10.0.0.1` | 指定 IP 的流量 |
| `tcp.analysis.retransmission` | 重传包 |
| `frame.len > 1400` | 大帧 |

## 输出格式

```bash
# JSON 输出
tshark -r capture.pcap -T json > output.json

# CSV 样式字段
tshark -r capture.pcap -T fields -E separator=, -e ip.src -e ip.dst

# PDML（XML）
tshark -r capture.pcap -T pdml > output.xml
```

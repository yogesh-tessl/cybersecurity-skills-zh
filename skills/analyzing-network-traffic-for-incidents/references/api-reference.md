# API 参考：网络流量事件分析

## tshark - CLI 版 Wireshark

### 基本语法
```bash
tshark -r <pcap_file> [options]
```

### 显示过滤器
```bash
tshark -r capture.pcap -Y "ip.addr==10.0.0.5"
tshark -r capture.pcap -Y "tcp.port==445"         # SMB
tshark -r capture.pcap -Y "http.request"           # HTTP 请求
tshark -r capture.pcap -Y "dns.qr==0"              # DNS 查询
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0"  # 仅 SYN
```

### 字段提取
```bash
tshark -r capture.pcap -T fields -e ip.src -e ip.dst -e tcp.dstport \
  -Y "tcp.flags.syn==1"
```

### 统计信息
```bash
tshark -r capture.pcap -q -z conv,ip       # IP 会话统计
tshark -r capture.pcap -q -z endpoints,ip  # IP 端点统计
tshark -r capture.pcap -q -z io,stat,60    # 每分钟 I/O 统计
tshark -r capture.pcap -q -z http,tree     # HTTP 请求树
tshark -r capture.pcap -q -z dns,tree      # DNS 查询树
```

### 对象导出
```bash
tshark -r capture.pcap --export-objects "http,/tmp/http_objects"
tshark -r capture.pcap --export-objects "smb,/tmp/smb_objects"
```

## Zeek - 网络安全监控

### PCAP 分析
```bash
zeek -r capture.pcap
zeek -r capture.pcap local     # 使用本地策略脚本
```

### 输出日志

| 日志文件 | 内容 |
|----------|------|
| `conn.log` | TCP/UDP/ICMP 连接 |
| `dns.log` | DNS 查询和响应 |
| `http.log` | HTTP 请求 |
| `ssl.log` | TLS/SSL 握手 |
| `files.log` | 文件传输 |
| `notice.log` | 安全通知 |

### Zeek-Cut 字段提取
```bash
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service
cat dns.log | zeek-cut query qtype_name answers
cat http.log | zeek-cut host uri method user_agent
```

## Suricata - IDS/IPS

### PCAP 分析
```bash
suricata -r capture.pcap -l /tmp/output -k none
suricata -r capture.pcap -S custom.rules -l /tmp/output
```

### 输出文件

| 文件 | 内容 |
|------|------|
| `fast.log` | 单行告警格式 |
| `eve.json` | JSON 事件日志（详细） |
| `stats.log` | 引擎性能统计 |

## 横向移动端口

| 端口 | 服务 | 重要性 |
|------|------|--------|
| 445 | SMB | 文件共享、PsExec、WMI |
| 3389 | RDP | 远程桌面 |
| 5985/5986 | WinRM | PowerShell 远程访问 |
| 22 | SSH | 安全 Shell |
| 135 | RPC | DCOM、WMI |
| 139 | NetBIOS | 传统文件共享 |

## Scapy - 数据包分析（Python）

### PCAP 读取
```python
from scapy.all import rdpcap, IP, TCP
packets = rdpcap("capture.pcap")
for pkt in packets:
    if IP in pkt and TCP in pkt:
        print(pkt[IP].src, pkt[TCP].dport)
```

## NetworkMiner - 制品提取

### 语法
```bash
NetworkMiner --inputfile capture.pcap --outputdir /tmp/artifacts
```
提取内容：文件、图像、凭据、会话、DNS、参数

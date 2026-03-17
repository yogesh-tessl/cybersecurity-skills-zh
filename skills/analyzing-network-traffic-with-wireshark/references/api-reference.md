# API 参考：Wireshark 和 tshark

## 实时捕获
```bash
tshark -i eth0                              # 在接口上捕获
tshark -i eth0 -w output.pcap              # 写入文件
tshark -i eth0 -a duration:60              # 捕获 60 秒
tshark -i eth0 -f "port 80"               # BPF 捕获过滤器
tshark -D                                   # 列出接口
```

## 显示过滤器（读取模式）
```bash
tshark -r capture.pcap -Y "<filter>"
```

### 常用过滤器
| 过滤器 | 用途 |
|--------|---------|
| `ip.addr == 10.0.0.5` | 到/来自 IP 的流量 |
| `tcp.port == 443` | 端口 443 上的流量 |
| `http.request` | 仅 HTTP 请求 |
| `dns.qr == 0` | 仅 DNS 查询 |
| `tls.handshake.type == 1` | TLS Client Hello |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | 仅 SYN |
| `frame.len > 1500` | 大帧 |
| `tcp.analysis.retransmission` | 重传 |
| `icmp` | ICMP 流量 |

## 字段提取
```bash
tshark -r capture.pcap -T fields \
  -e frame.time -e ip.src -e ip.dst -e tcp.dstport \
  -E separator="," -E header=y
```

### 常用字段
| 字段 | 描述 |
|-------|-------------|
| `frame.time` | 数据包时间戳 |
| `ip.src` / `ip.dst` | 源/目标 IP |
| `tcp.srcport` / `tcp.dstport` | TCP 端口 |
| `http.request.method` | HTTP 方法 |
| `http.host` | HTTP Host 头 |
| `http.request.uri` | 请求 URI |
| `http.user_agent` | User-Agent |
| `dns.qry.name` | DNS 查询名称 |
| `tls.handshake.extensions_server_name` | TLS SNI |
| `tls.handshake.ja3` | JA3 指纹 |

## 统计
```bash
tshark -r capture.pcap -q -z conv,ip         # IP 对话
tshark -r capture.pcap -q -z endpoints,ip    # IP 端点
tshark -r capture.pcap -q -z io,stat,60      # 每分钟 I/O
tshark -r capture.pcap -q -z io,phs          # 协议层级
tshark -r capture.pcap -q -z http,tree       # HTTP 统计
tshark -r capture.pcap -q -z dns,tree        # DNS 统计
tshark -r capture.pcap -q -z expert          # 专家信息
```

## 对象导出
```bash
tshark -r capture.pcap --export-objects "http,/output/dir"
tshark -r capture.pcap --export-objects "smb,/output/dir"
tshark -r capture.pcap --export-objects "tftp,/output/dir"
tshark -r capture.pcap --export-objects "imf,/output/dir"
```

## 流跟踪
```bash
tshark -r capture.pcap -z follow,tcp,ascii,0
tshark -r capture.pcap -z follow,http,ascii,0
tshark -r capture.pcap -z follow,tls,ascii,0
```

## Wireshark GUI 快捷键

| 快捷键 | 操作 |
|----------|--------|
| `Ctrl+F` | 查找数据包 |
| `Ctrl+G` | 跳转到数据包 |
| `Ctrl+Shift+E` | 导出对象 |
| `Ctrl+H` | 跟踪流 |

## editcap - PCAP 操作

```bash
editcap -A "2024-01-15 09:00" -B "2024-01-15 10:00" in.pcap out.pcap  # 时间过滤
editcap -c 1000 large.pcap split.pcap    # 拆分为 1000 包的文件
editcap -F pcap in.pcapng out.pcap       # 转换格式
```

## mergecap - 合并 PCAP

```bash
mergecap -w merged.pcap file1.pcap file2.pcap
```

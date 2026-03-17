# ARP 投毒检测 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| scapy | `pip install scapy` | PCAP 解析和 ARP 数据包分析 |

## Scapy ARP 数据包字段

| 字段 | 描述 |
|-------|-------------|
| `op` | 操作：1=请求，2=应答 |
| `hwsrc` | 源 MAC 地址 |
| `psrc` | 源 IP 地址 |
| `hwdst` | 目标 MAC 地址 |
| `pdst` | 目标 IP 地址 |

## ARP 欺骗指标

| 指标 | 描述 | 严重性 |
|-----------|-------------|----------|
| IP 对应重复 MAC | 同一 IP 映射到多个 MAC | 严重 |
| MAC 声称多个 IP | 一个 MAC 响应 3+ 个 IP | 高 |
| 免费 ARP 洪水 | 过多未请求的 ARP 应答 | 中 |
| ARP 地址跳变 | IP/MAC 映射快速更改 | 高 |

## Scapy PCAP 分析

```python
from scapy.all import rdpcap, ARP
packets = rdpcap("capture.pcap")
arp_replies = [p for p in packets if ARP in p and p[ARP].op == 2]
```

## 系统 ARP 表

```bash
arp -a                  # 显示 ARP 表
arp -d <ip>            # 删除 ARP 条目
ip neigh show          # Linux：显示邻居表
```

## arpwatch 数据库格式

```
<mac>\t<ip>\t<timestamp>\t<hostname>
```

## 检测工具

| 工具 | 描述 |
|------|-------------|
| arpwatch | 监控 ARP 表变化，地址跳变时发送邮件 |
| arpsnitch | 实时 ARP 欺骗告警 |
| XArp | 高级 ARP 欺骗检测 |
| Snort 规则 | `alert arp any any -> any any (msg:"ARP spoof"; ...)` |

## 外部参考

- Scapy 文档
- arpwatch 手册
- MITRE T1557.002 — ARP 缓存投毒

# API 参考 — 执行网络数据包捕获分析

## 使用的库
- **scapy**：PCAP 解析、协议解析、数据包分析
- **subprocess**：执行 tshark 进行 HTTP 提取和会话分析
- **collections.Counter**：流量统计聚合

## CLI 接口
```
python agent.py analyze --pcap capture.pcap
python agent.py http --pcap capture.pcap
python agent.py suspicious --pcap capture.pcap
python agent.py conversations --pcap capture.pcap
```

## 核心函数

### `analyze_pcap_scapy(pcap_file)` — 协议和 IP 统计
返回：协议分布、最活跃源/目的 IP、最常用目标端口、DNS 查询。

### `extract_http_requests(pcap_file)` — 通过 tshark 提取 HTTP 请求
提取：HTTP 请求的源/目的 IP、方法、主机、URI、User-Agent。

### `detect_suspicious_traffic(pcap_file)` — 异常检测
检测：端口扫描（向同一目标发送 >= 20 个 SYN）、DNS 渗出（查询 > 60 个字符）、可疑端口（4444、31337、6667 等）。

### `conversation_analysis(pcap_file)` — TCP 会话摘要
使用 tshark `-z conv,tcp` 获取会话级统计数据。

## 可疑端口检测
4444, 5555, 6666, 8888, 9999, 1234, 31337, 12345, 6667, 6697

## 检测类别
| 发现 | 严重级别 | 触发条件 |
|------|----------|----------|
| PORT_SCAN | HIGH | 向同一目标发送 >= 20 个 SYN 数据包 |
| DNS_EXFILTRATION | HIGH | DNS 查询长度 > 60 个字符 |
| SUSPICIOUS_PORTS | MEDIUM | 已知 C2 端口上的流量 |

## 依赖项
```
pip install scapy
```
系统依赖：tshark（可选，用于 HTTP 和会话分析）

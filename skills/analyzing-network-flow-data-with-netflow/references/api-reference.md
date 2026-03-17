# API 参考：NetFlow v9/IPFIX 分析

## Python netflow 库
```python
import netflow
# 解析原始 NetFlow 数据包
packet, templates = netflow.parse_packet(raw_bytes, templates={})
# templates 在 v9/IPFIX 的多次调用之间必须持久保存
for flow in packet.flows:
    flow.IPV4_SRC_ADDR  # 源 IP
    flow.IPV4_DST_ADDR  # 目标 IP
    flow.L4_SRC_PORT    # 源端口
    flow.L4_DST_PORT    # 目标端口
    flow.PROTOCOL       # IP 协议（6=TCP, 17=UDP）
    flow.IN_BYTES       # 传输字节数
    flow.IN_PKTS        # 数据包数量
    flow.TCP_FLAGS      # TCP 标志位掩码
    flow.FIRST_SWITCHED # 流开始时间
    flow.LAST_SWITCHED  # 流结束时间
```

## CLI 工具
```bash
python -m netflow.collector -p 9995 -D /tmp/flows  # 采集器
python -m netflow.analyzer -f /tmp/flows/*.json     # 分析器
```

## NetFlow v9 字段类型
| 字段 | ID | 描述 |
|-------|-----|-------------|
| IN_BYTES | 1 | 入站字节数 |
| IN_PKTS | 2 | 入站数据包数 |
| PROTOCOL | 4 | IP 协议 |
| L4_SRC_PORT | 7 | 源端口 |
| IPV4_SRC_ADDR | 8 | 源 IPv4 地址 |
| L4_DST_PORT | 11 | 目标端口 |
| IPV4_DST_ADDR | 12 | 目标 IPv4 地址 |
| TCP_FLAGS | 6 | TCP 标志位 |
| FIRST_SWITCHED | 22 | 流开始系统运行时间 |
| LAST_SWITCHED | 21 | 流结束系统运行时间 |

## 检测算法
| 模式 | 方法 | 阈值 |
|---------|--------|-----------|
| 端口扫描 | 每对源-目标的唯一目标端口数 | >20 个端口 |
| 网络扫描 | 每源地址的唯一目标 IP 数 | >50 台主机 |
| 数据外泄 | 每对源-目标的总字节数 | >100MB |
| C2 信标 | 间隔抖动率 | <0.15 |

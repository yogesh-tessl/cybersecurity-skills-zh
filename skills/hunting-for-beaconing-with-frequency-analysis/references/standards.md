# 标准与参考资料 - 基于频率分析的信标检测

## MITRE ATT&CK 命令与控制（Command and Control，TA0011）

| 技术编号 | 名称 | 信标指标 |
|-----------|------|-------------------|
| T1071.001 | Web Protocols | HTTP/HTTPS 具有规律间隔的周期性连接 |
| T1071.004 | DNS | DNS 查询模式，含高熵子域的隧道 |
| T1573.001 | Symmetric Cryptography | 具有一致数据包大小的加密 C2 信道 |
| T1573.002 | Asymmetric Cryptography | 使用自定义或自签名证书的 TLS C2 |
| T1572 | Protocol Tunneling | DNS-over-HTTPS、具有周期性模式的 ICMP 隧道 |
| T1568.002 | Domain Generation Algorithms | 高熵算法生成域名 |
| T1568.001 | Fast Flux DNS | 快速轮换的 C2 基础设施 IP 地址 |
| T1132.001 | Standard Encoding | C2 流量中 Base64/十六进制编码数据 |
| T1095 | Non-Application Layer Protocol | ICMP、原始 TCP/UDP 隐蔽 C2 |
| T1090 | Proxy | 隐藏来源的多跳 C2 基础设施 |
| T1102 | Web Service | 利用合法云服务的 C2 |

## 信标检测阈值

| 指标 | 阈值 | 理由 |
|--------|-----------|-----------|
| 变异系数（CV） | < 0.20 | 周期性自动通信的强指标 |
| 最小信标间隔 | > 30 秒 | 低于此值可能为流媒体或轮询流量 |
| 最大信标间隔 | < 86400 秒 | 超过 24 小时则统计显著性降低 |
| 最小连接次数 | > 50 次/24 小时 | 可靠统计分析所需的样本量 |
| 数据大小 CV | < 0.30 | 一致的有效载荷表明自动化心跳 |
| 域名注册时长 | < 30 天 | 新注册域名与 C2 基础设施关联 |

## 已知 C2 框架默认信标配置

| 框架 | 默认间隔 | 默认抖动 | 协议 | 检测备注 |
|-----------|-----------------|----------------|-----------|-----------------|
| Cobalt Strike | 60 秒 | 0-50% | HTTPS, DNS | Malleable C2 配置文件可修改所有默认值 |
| Sliver | 60 秒 | 0-30% | HTTPS, mTLS, WireGuard, DNS | 支持域前置 |
| Brute Ratel C4 | 60 秒 | 10-30% | HTTPS, DNS | 设计用于规避 EDR 检测 |
| Metasploit Meterpreter | 5 秒 | 0% | TCP, HTTP/S | 可通过 handler 高度配置 |
| Havoc | 5 秒 | 0-20% | HTTPS | Demon agent 带睡眠混淆 |
| Mythic | 可配置 | 可配置 | HTTP/S, TCP, WebSocket | 取决于 agent 行为 |
| Covenant | 10 秒 | 10% | HTTP/S | 基于 .NET 的 C2 框架 |
| Empire/Starkiller | 5 秒 | 0-20% | HTTP/S | 基于 Python 的监听器 |

## 信标检测的统计方法

| 方法 | 描述 | 最适合场景 |
|--------|-------------|----------|
| 变异系数（CV） | 间隔的标准差/均值 | 低抖动的规律性信标 |
| 快速傅里叶变换（FFT） | 频域分析 | 在嘈杂数据中检测周期性信号 |
| 自相关 | 不同滞后的自相关性 | 识别重复模式 |
| 中位绝对偏差（MAD） | 鲁棒的变异性度量 | 抗噪声的信标检测 |
| Kullback-Leibler 散度 | 分布比较 | 将观察到的间隔与均匀分布比较 |

## RITA 信标评分算法

RITA 使用 0-1 评分对信标进行评估，依据：
- **时间戳分数**：连接间隔的规律性
- **数据大小分数**：传输字节的一致性
- **连接次数**：分析窗口内的连接量
- **持续时长**：信标模式已持续的时间

综合评分超过 0.70 视为高置信度信标。

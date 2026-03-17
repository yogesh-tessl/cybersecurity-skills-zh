# 标准与参考资料 - C2 信标检测

## MITRE ATT&CK 命令与控制（Command and Control，TA0011）

| 技术编号 | 名称 | 指标 |
|-----------|------|-----------|
| T1071.001 | Web Protocols | HTTP/HTTPS 周期性连接 |
| T1071.004 | DNS | DNS 查询模式、隧道 |
| T1573.001 | Symmetric Cryptography | 加密 C2 信道 |
| T1573.002 | Asymmetric Cryptography | 使用自定义证书的 TLS C2 |
| T1572 | Protocol Tunneling | DNS over HTTPS、ICMP 隧道 |
| T1568.002 | Domain Generation Algorithms | 随机域名模式 |
| T1568.001 | Fast Flux DNS | 快速轮换 IP |
| T1132.001 | Standard Encoding | C2 流量中的 Base64 |
| T1132.002 | Non-Standard Encoding | 自定义编码方案 |
| T1095 | Non-Application Layer Protocol | ICMP、原始 TCP/UDP C2 |
| T1090 | Proxy | 多跳 C2 基础设施 |
| T1090.002 | External Proxy | 外部中继节点 |
| T1102 | Web Service | 利用合法服务的 C2 |
| T1105 | Ingress Tool Transfer | 通过 C2 下载工具 |

## 信标检测阈值

| 指标 | 阈值 | 备注 |
|--------|-----------|-------|
| 变异系数（CV） | < 0.20 | 强周期性指标 |
| 最小信标间隔 | > 30 秒 | 低于此值可能为流媒体 |
| 唯一目标数 | 单个域/IP | C2 通常仅针对 1 个目标 |
| 会话持续时长 | > 24 小时 | 持续性 C2 活动 |
| 数据大小一致性 | < 20% 偏差 | 心跳式有效载荷大小 |
| 连接次数 | > 50 次/天 | 分析的有意义样本 |

## 已知 C2 框架特征

| 框架 | 默认间隔 | 抖动 | 协议 | JA3 哈希 |
|-----------|-----------------|--------|----------|----------|
| Cobalt Strike | 60 秒 | 0-50% | HTTPS, DNS | 多个已知哈希 |
| Metasploit Meterpreter | 5 秒 | 0% | TCP, HTTP/S | 取决于框架 |
| Sliver | 60 秒 | 0-30% | HTTPS, mTLS, WireGuard | 不同 |
| Brute Ratel C4 | 60 秒 | 10-30% | HTTPS, DNS | 不同 |
| Havoc | 5 秒 | 0-20% | HTTPS | 不同 |
| Mythic | 可配置 | 可配置 | HTTP/S, TCP | 取决于 Agent |
| Covenant | 10 秒 | 10% | HTTP/S | .NET TLS |
| Empire/Starkiller | 5 秒 | 0-20% | HTTP/S | Python TLS |

## 数据源

| 来源 | 数据类型 | 用途 |
|--------|-----------|-----|
| Zeek conn.log | 连接元数据 | 持续时长、字节数、频率 |
| Zeek dns.log | DNS 查询 | 域名分析、DGA 检测 |
| Zeek http.log | HTTP 头部 | User-Agent、URI 模式 |
| Zeek ssl.log | TLS 元数据 | JA3、证书分析 |
| 代理日志 | 完整 URL、user-agent | 内容检查 |
| Sysmon Event 3 | 网络连接 | 进程与连接映射 |
| Sysmon Event 22 | DNS 查询 | DNS 进程归因 |
| NetFlow/IPFIX | 网络流 | 流量和时间分析 |
| 防火墙日志 | 允许/拒绝及时间 | 连接频率 |

## DNS 隧道指标

| 指标 | 描述 |
|-----------|-------------|
| 高查询量 | 单个域每小时超过 100 次查询 |
| 长子域标签 | 子域超过 30 个字符 |
| 高熵子域 | Base32/64 编码数据 |
| TXT 记录查询 | 用于数据传输的大型 TXT 记录 |
| NULL/CNAME 响应 | 异常记录类型 |
| 唯一子域数量 | 每个域有大量唯一子域 |

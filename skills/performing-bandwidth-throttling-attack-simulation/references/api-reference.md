# API 参考：执行带宽限速攻击模拟

## Scapy 库

| 函数/类 | 描述 |
|----------------|-------------|
| `IP(dst=target)` | 构造到目标的 IP 数据包 |
| `UDP(sport, dport)` | 构造用于带宽泛洪的 UDP 数据包 |
| `Raw(load=bytes)` | 添加原始载荷以控制数据包大小 |
| `send(packet, verbose)` | 在三层发送数据包 |
| `RandShort()` | 生成随机源端口 |

## tc（流量控制）命令

| 命令 | 描述 |
|---------|-------------|
| `tc qdisc add dev <iface> root netem rate <rate>` | 应用带宽限速 |
| `tc qdisc add dev <iface> root netem delay <ms>` | 添加延迟 |
| `tc qdisc add dev <iface> root netem loss <pct>` | 添加丢包 |
| `tc qdisc del dev <iface> root` | 移除所有 tc 规则 |
| `tc qdisc show dev <iface>` | 显示当前 tc 配置 |

## iperf3（带宽测量）

| 参数 | 描述 |
|------|-------------|
| `-c <server>` | 连接到 iperf3 服务器 |
| `-t <seconds>` | 测试持续时间 |
| `-J` | 以 JSON 格式输出 |
| `-u` | 使用 UDP 替代 TCP |
| `-b <bandwidth>` | UDP 测试的目标带宽 |

## 核心库

- **scapy** (`pip install scapy`)：用于生成带宽泛洪流量的数据包构造库
- **iperf3**：带宽测量工具（系统二进制）
- **subprocess**（标准库）：执行 tc 和 iperf3 命令

## 配置

| 变量 | 描述 |
|----------|-------------|
| 接口 | 应用限速规则的网络接口 |
| Root/sudo | tc 和 Scapy 需要 root 权限 |
| iperf3 服务器 | 用于带宽测量的远程 iperf3 服务器 |

## 安全控制

| 控制 | 用途 |
|---------|---------|
| 书面授权 | 任何带宽测试前的必要前提 |
| `remove_tc_throttle()` | 测试后务必移除 tc 规则 |
| 数据包数量限制 | 控制泛洪量以防止意外 DoS |
| 隔离网络 | 仅在隔离测试段运行 |

## 参考资料

- [Scapy 文档](https://scapy.readthedocs.io/)
- [Linux tc 手册](https://man7.org/linux/man-pages/man8/tc.8.html)
- [netem 网络模拟器](https://man7.org/linux/man-pages/man8/tc-netem.8.html)
- [iperf3 文档](https://iperf.fr/iperf-doc.php)

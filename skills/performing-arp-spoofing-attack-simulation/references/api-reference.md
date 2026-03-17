# API 参考：执行 ARP 欺骗攻击模拟

## Scapy 库（核心）

| 函数/类 | 描述 |
|----------------|-------------|
| `ARP(op="is-at", psrc=ip, hwsrc=mac)` | 构造 ARP 响应（投毒）数据包 |
| `Ether(dst=mac)` | 使用目标 MAC 构造以太网帧 |
| `srp(packet, timeout, iface)` | 发送并接收二层数据包（ARP 解析） |
| `sendp(packet, iface)` | 在二层发送数据包而不等待响应 |
| `get_if_hwaddr(iface)` | 获取本地接口的 MAC 地址 |
| `get_if_list()` | 列出可用网络接口 |
| `conf.iface` | 获取/设置默认网络接口 |

## ARP 数据包字段

| 字段 | 描述 |
|-------|-------------|
| `op` | 操作：`"who-has"`（请求）或 `"is-at"`（响应） |
| `psrc` | 源协议（IP）地址 |
| `pdst` | 目标协议（IP）地址 |
| `hwsrc` | 源硬件（MAC）地址 |
| `hwdst` | 目标硬件（MAC）地址 |

## 检测验证命令

| 命令 | 平台 | 描述 |
|---------|----------|-------------|
| `show ip arp inspection statistics` | Cisco IOS | DAI 统计和违规 |
| `show ip arp inspection log` | Cisco IOS | DAI 违规日志条目 |
| `arpwatch -i eth0` | Linux | 监控 ARP 表变化 |
| `ip neigh show` | Linux | 显示当前 ARP 缓存 |

## 关键库

- **scapy**（`pip install scapy`）：数据包构造和网络交互
- **netifaces**：跨平台网络接口信息
- **nmap**（python-nmap）：作为 ARP 扫描替代方案的网络主机发现

## 配置

| 变量 | 描述 |
|----------|-------------|
| 接口 | 与目标同一 VLAN 的网络接口（如 `eth0`） |
| Root/Admin | Scapy 需要 root/管理员权限才能使用原始套接字 |

## 安全控制

| 控制 | 用途 |
|---------|---------|
| 书面授权 | 任何 ARP 欺骗前的法律要求 |
| `restore_arp()` | 模拟后始终恢复合法 ARP 条目 |
| 数据包数量限制 | 将欺骗轮次限制在检测测试所需的最小值 |
| 隔离 VLAN | 在隔离的测试网络段上运行模拟 |

## 参考资料

- [Scapy 文档](https://scapy.readthedocs.io/)
- [动态 ARP 检测（Cisco）](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-12/configuration_guide/sec/b_1612_sec_9300_cg/dynamic_arp_inspection.html)
- [OWASP 测试指南 - 网络](https://owasp.org/www-project-web-security-testing-guide/)

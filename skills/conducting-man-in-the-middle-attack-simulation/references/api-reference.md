# API 参考：中间人攻击模拟智能体

## 概述

使用 Scapy 进行 ARP 欺骗模拟中间人攻击，检测明文协议使用情况，并检查 HSTS 执行情况。仅适用于授权的渗透测试（penetration testing）和实验室环境。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| scapy | >=2.5 | ARP 欺骗、数据包嗅探、主机发现 |
| requests | >=2.28 | HSTS 和 SSL 剥离检查 |

## CLI 用法

```bash
# 主机发现和明文检测
python agent.py --network 192.168.1.0/24 --interface eth0 --duration 60

# 完整中间人攻击模拟
python agent.py --target 192.168.1.100 --gateway 192.168.1.1 --interface eth0
```

## 核心函数

### `get_mac(ip_address)`
使用 Scapy 的 ARP 请求解析给定 IP 的 MAC 地址。

### `discover_hosts(network_cidr)`
使用 ARP 广播扫描发现网络分段上的活跃主机。

### `arp_spoof(target_ip, spoof_ip, target_mac)`
发送伪造的 ARP 应答，将流量重定向到攻击者机器。

### `arp_restore(target_ip, gateway_ip, target_mac, gateway_mac)`
测试完成后通过发送正确的 ARP 应答恢复原始 ARP 表。

### `detect_cleartext_protocols(interface, duration)`
嗅探网络流量中的明文协议：HTTP（80）、FTP（21）、Telnet（23）、SMTP（25）、POP3（110）、IMAP（143）。

### `check_hsts_enforcement(target_url)`
检查 HTTP 响应中的 Strict-Transport-Security 头部。

### `run_mitm_simulation(target_ip, gateway_ip, interface, duration)`
执行受控的 ARP 欺骗中间人攻击模拟，完成后自动恢复 ARP。

## 使用的 Scapy 函数

| 函数 | 用途 |
|----------|---------|
| `ARP()` | 创建 ARP 请求/应答数据包 |
| `Ether()` | 创建以太网帧 |
| `srp()` | 发送和接收二层数据包 |
| `send()` | 在三层发送数据包 |
| `sniff()` | 捕获网络流量 |

## 检测到的明文协议

| 端口 | 协议 | 风险 |
|------|----------|------|
| 80 | HTTP | 凭据拦截 |
| 21 | FTP | 明文认证 |
| 23 | Telnet | 完整会话劫持 |
| 25 | SMTP | 邮件拦截 |
| 110 | POP3 | 邮件凭据窃取 |
| 143 | IMAP | 邮件凭据窃取 |

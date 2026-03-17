# API 参考：VLAN 跳转攻击 Agent

## 概述

在授权渗透测试环境中，使用 scapy 进行 DTP 交换机欺骗和 802.1Q 双标签攻击，测试 VLAN 分段有效性。

## 依赖

| 包 | 版本 | 用途 |
|----|------|------|
| scapy | >= 2.5 | 构造 DTP 和 Dot1Q 帧 |
| subprocess | stdlib | 接口管理和 modprobe |

## 核心函数

### `listen_for_dtp(iface, timeout)`
嗅探接口上的 DTP 帧以检测中继协商能力。
- **返回**：包含 `dtp_frames_received`、`dtp_active`、`details` 的 `dict`

### `listen_for_cdp_lldp(iface, timeout)`
捕获 CDP 和 LLDP 发现帧以识别所连交换机。
- **返回**：包含 `frames` 和 `switch_discovered` 的 `dict`

### `send_dtp_desirable(iface, count)`
发送 DTP Desirable 帧，尝试在接入端口上协商中继链路。
- **协议**：组播至 `01:00:0c:cc:cc:cc`
- **返回**：包含 `frames_sent`、`type` 的 `dict`

### `create_vlan_interface(iface, vlan_id, ip_addr)`
成功协商中继后创建 802.1Q VLAN 子接口。
- **需要**：`8021q` 内核模块
- **返回**：包含 `vlan_interface`、`vlan_id`、`ip` 的 `dict`

### `send_double_tagged(iface, outer_vlan, inner_vlan, target_ip)`
构造并发送双标签 802.1Q 帧进行 VLAN 跳转。
- **注意**：单向攻击——预期无返回流量
- **返回**：包含 VLAN ID 和目标的 `dict`

### `cleanup_vlan_interfaces(iface, vlan_ids)`
删除测试期间创建的 VLAN 子接口。

### `run_assessment(iface, target_vlans, target_ips)`
完整评估：DTP 监听、交换机欺骗、双标签攻击、清理。

## Scapy 使用的层

| 层 | 用途 |
|----|------|
| `Ether` | 以太网帧构造 |
| `Dot1Q` | 802.1Q VLAN 标签（单标签和双标签） |
| `LLC/SNAP` | DTP 帧封装 |
| `IP/ICMP` | VLAN 可达性测试载荷 |

## 要求

- 原始数据包操作需要 root/sudo 权限
- 支持混杂模式的网络接口
- 目标网络测试授权

## 用法

```bash
sudo python agent.py eth0
```

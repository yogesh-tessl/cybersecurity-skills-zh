# API 参考：使用防火墙区域实施网络分段

## 区域信任级别

| 区域 | 信任级别 | 典型 VLAN | 默认策略 |
|------|---------|----------|---------|
| Internet | 0（不受信任） | 无 | 拒绝所有入站 |
| DMZ | 1（低） | 10-19 | 允许特定入站服务 |
| Guest | 1（低） | 50-59 | 仅互联网，拒绝内网访问 |
| Corporate | 3（中） | 100-199 | 允许出站，限制入站 |
| Server/DC | 4（高） | 200-299 | 严格 ACL，限制管理员 |
| PCI CDE | 5（关键） | 300-309 | 符合 PCI DSS 的隔离 |
| Management | 5（关键） | 900-909 | 仅跳板机 |
| OT/SCADA | 5（关键） | 400-409 | 物理隔离或严格防火墙 |

## Palo Alto 区域 CLI 命令

```bash
# 创建安全区域
set network zone trust network layer3 ethernet1/2
set network zone untrust network layer3 ethernet1/1
set network zone dmz network layer3 ethernet1/3

# 区间安全策略
set rulebase security rules Allow-Corp-to-DMZ from trust to dmz \
  application web-browsing action allow log-end yes

# 默认拒绝规则
set rulebase security rules Deny-All from any to any application any action deny log-start yes
```

## Cisco ASA 区域命令

```bash
# 定义 nameif 和安全级别
interface GigabitEthernet0/0
  nameif outside
  security-level 0
interface GigabitEthernet0/1
  nameif inside
  security-level 100
interface GigabitEthernet0/2
  nameif dmz
  security-level 50

# 区间流量 ACL
access-list OUTSIDE_IN extended permit tcp any host 192.168.10.5 eq 443
access-group OUTSIDE_IN in interface outside
```

## PCI DSS 分段要求

| 要求 | 控制措施 |
|------|---------|
| Req 1.2 | 限制不受信任网络与 CDE 之间的连接 |
| Req 1.3 | 禁止公共网络直接访问 CDE |
| Req 1.4 | 便携设备上安装个人防火墙 |
| Req 11.3.4 | 渗透测试验证分段有效性 |

## VLAN 中继（802.1Q）

```bash
# Cisco 交换机 VLAN 配置
vlan 100
  name Corporate
vlan 200
  name Servers
vlan 300
  name PCI_CDE

interface GigabitEthernet0/1
  switchport mode trunk
  switchport trunk allowed vlan 100,200,300
```

### 参考资料

- NIST SP 800-41: https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final
- PCI DSS v4.0 网络分段: https://www.pcisecuritystandards.org/
- CIS Controls v8 Control 12: https://www.cisecurity.org/controls/v8

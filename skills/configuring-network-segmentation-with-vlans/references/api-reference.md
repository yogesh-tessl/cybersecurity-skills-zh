# API 参考：VLAN 网络分段智能体

## 概述

使用 Netmiko 和 NAPALM 在 Cisco 及多厂商交换机上配置和审计基于 VLAN 的网络分段。创建 VLAN、配置接入/中继端口、加固未使用端口，并审计 VLAN 跳跃漏洞。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| netmiko | >=4.0 | 基于 SSH 的交换机配置 |
| napalm | >=4.0 | 多厂商网络设备管理 |

## CLI 用法

```bash
# 审计 VLAN 配置
python agent.py --host 192.168.1.1 --username admin --password pass --audit-only

# 完整配置模式
python agent.py --host 192.168.1.1 --username admin --password pass --device-type cisco_ios
```

## 核心函数

### `connect_netmiko(host, username, password, device_type)`
通过 Netmiko 建立 SSH 连接，支持 cisco_ios、cisco_nxos、arista_eos、juniper_junos。

### `get_vlan_config(conn)`
使用 TextFSM 解析 `show vlan brief` 输出，获取当前 VLAN 配置。

### `create_vlan(conn, vlan_id, vlan_name)`
在交换机上创建带名称的新 VLAN。

### `configure_access_port(conn, interface, vlan_id)`
将端口配置为接入模式，含端口安全、PortFast 和 BPDU 防护。

### `configure_trunk_port(conn, interface, allowed_vlans)`
配置中继端口，含明确允许的 VLAN 列表、本征 VLAN 999 和禁用 DTP。

### `harden_unused_ports(conn, interfaces)`
将未使用端口分配到隔离 VLAN 999 并关闭。

### `configure_inter_vlan_acl(conn, acl_name, rules)`
为 VLAN 间路由访问控制创建扩展 ACL。

### `audit_vlan_security(conn)`
检查：默认本征 VLAN、未加固的未使用端口、已启用 DTP 协商。

### `get_napalm_config(host, username, password, driver)`
使用 NAPALM 获取设备事实、接口和 VLAN 信息，支持多厂商。

## 安全检查

| 检查项 | 严重性 | 问题 |
|-------|----------|-------|
| 本征 VLAN | 中 | 中继上的默认 VLAN 1 会启用 VLAN 跳跃 |
| 未使用端口 | 低 | 未加固的端口允许未授权的网络访问 |
| DTP 协商 | 高 | 动态中继协商启用 VLAN 跳跃攻击 |
| 端口安全 | 中 | 缺少 MAC 地址限制 |

## 支持的设备类型

Netmiko：`cisco_ios`、`cisco_nxos`、`arista_eos`、`juniper_junos`、`hp_procurve`
NAPALM：`ios`、`nxos`、`eos`、`junos`

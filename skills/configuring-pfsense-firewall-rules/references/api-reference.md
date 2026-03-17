# API 参考：pfSense 防火墙配置智能体

## 概述

通过 REST API 管理 pfSense 防火墙规则：创建 LAN/DMZ/访客隔离规则、配置 NAT 端口转发，并审计过于宽松或未记录的规则条目。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | pfSense REST API 通信 |

## 前置条件

- pfSense 2.7+ 并安装 `pfsense-api` 包
- 在 pfSense WebConfigurator 中配置 API 密钥和密钥

## CLI 用法

```bash
# 审计现有规则
python agent.py --url https://192.168.1.1 --api-key <key> --api-secret <secret> --audit-only

# 创建 DMZ 和访客隔离规则
python agent.py --url https://192.168.1.1 --api-key <key> --api-secret <secret> \
  --setup-dmz --setup-guest
```

## 核心函数

### `PfSenseAPI(base_url, api_key, api_secret)`
pfSense 的 REST API 客户端，具有 GET、POST、PUT、DELETE 方法。

### `get_firewall_rules(api)`
从 pfSense 获取所有已配置的防火墙规则。

### `create_firewall_rule(api, interface, action, protocol, source, destination, dst_port, description)`
在指定接口上创建新的防火墙规则。

### `create_lan_to_wan_rules(api)`
创建标准 LAN 出站规则：允许 HTTP、HTTPS、DNS；阻止其他所有流量。

### `create_dmz_rules(api, dmz_interface)`
创建 DMZ 隔离规则：允许入站 Web 流量，阻止 DMZ 到 LAN。

### `create_guest_isolation_rules(api, guest_interface)`
阻止访客网络访问所有 RFC1918 地址范围，仅允许互联网访问。

### `configure_nat_port_forward(api, interface, external_port, target_ip, target_port)`
创建入站服务访问的 NAT 端口转发规则。

### `audit_firewall_rules(rules)`
审计：任意到任意的 Pass 规则、无描述的规则和已禁用的规则。

## 使用的 pfSense API 端点

| 端点 | 方法 | 用途 |
|----------|--------|---------|
| `/api/v1/firewall/rule` | GET | 列出所有规则 |
| `/api/v1/firewall/rule` | POST | 创建新规则 |
| `/api/v1/firewall/nat/port_forward` | POST | 创建 NAT 规则 |
| `/api/v1/diagnostics/system_log/firewall` | GET | 获取防火墙日志 |

## 规则模板

| 模板 | 规则数 | 用途 |
|----------|-------|---------|
| LAN-to-WAN | 5 | 标准出站（HTTP、HTTPS、DNS + 阻止所有） |
| DMZ | 6 | Web 入站、阻止到 LAN、有限出站 |
| Guest | 6 | 阻止 RFC1918，仅允许互联网 |

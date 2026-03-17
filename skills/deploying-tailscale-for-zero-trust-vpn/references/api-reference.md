# Tailscale 零信任 VPN — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| requests | `pip install requests` | Tailscale API v2 客户端 |

## Tailscale API v2 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/api/v2/tailnet/{tailnet}/devices` | 列出 tailnet 中的所有设备 |
| GET | `/api/v2/tailnet/{tailnet}/acl` | 获取 ACL 策略 |
| PUT | `/api/v2/tailnet/{tailnet}/acl` | 更新 ACL 策略 |
| GET | `/api/v2/tailnet/{tailnet}/dns/nameservers` | 获取 DNS 域名服务器 |
| GET | `/api/v2/tailnet/{tailnet}/keys` | 列出认证密钥 |
| GET | `/api/v2/device/{deviceid}` | 获取设备详情 |
| DELETE | `/api/v2/device/{deviceid}` | 从 tailnet 中移除设备 |
| GET | `/api/v2/tailnet/{tailnet}/webhooks` | 列出 Webhook |

## 基础 URL 和认证

```
基础 URL：https://api.tailscale.com
请求头：Authorization: Bearer <api-key>
```

## ACL 策略结构

| 字段 | 描述 |
|------|------|
| `acls` | 访问控制规则（src、dst、action）|
| `groups` | 用户命名组 |
| `tagOwners` | 基于标签的设备所有权 |
| `ssh` | Tailscale SSH 访问规则 |
| `autoApprovers` | 自动批准路由和出口节点 |
| `tests` | ACL 策略单元测试 |

## 设备字段

| 字段 | 描述 |
|------|------|
| `hostname` | 设备主机名 |
| `os` | 操作系统 |
| `clientVersion` | Tailscale 客户端版本 |
| `keyExpiryDisabled` | 是否禁用密钥到期 |
| `online` | 当前在线状态 |
| `lastSeen` | 最后在线时间戳 |
| `addresses` | Tailscale IP 地址 |

## 外部参考

- [Tailscale API 文档](https://tailscale.com/api)
- [Tailscale ACL 策略](https://tailscale.com/kb/1018/acls)
- [Tailscale SSH](https://tailscale.com/kb/1193/tailscale-ssh)

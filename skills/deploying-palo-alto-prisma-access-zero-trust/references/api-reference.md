# Palo Alto Prisma Access 零信任 — API 参考

## 认证

| 参数 | 值 |
|------|-----|
| Token URL | `https://auth.apps.paloaltonetworks.com/oauth2/access_token` |
| 授权类型 | `client_credentials` |
| Scope | `tsg_id:<tenant_service_group_id>` |

## SASE 配置 API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/sse/config/v1/remote-networks` | 列出远程网络连接 |
| GET | `/sse/config/v1/service-connections` | 列出服务连接 |
| GET | `/sse/config/v1/ike-gateways` | 列出 IKE 网关配置 |
| GET | `/sse/config/v1/security-rules` | 列出安全策略规则 |
| GET | `/sse/config/v1/hip-profiles` | 列出主机信息配置文件 |
| GET | `/sse/config/v1/mobile-agent/global-settings` | GlobalProtect 移动用户配置 |
| POST | `/sse/config/v1/security-rules` | 创建安全规则 |
| PUT | `/sse/config/v1/security-rules/{id}` | 更新安全规则 |

## 基础 URL

```
https://api.sase.paloaltonetworks.com
```

## 安全规则操作

| 操作 | 描述 |
|------|------|
| `allow` | 允许匹配规则的流量 |
| `deny` | 阻断匹配规则的流量 |
| `drop` | 静默丢弃流量 |
| `reset-client` | 向客户端发送 TCP RST |

## HIP 匹配条件

| 字段 | 描述 |
|------|------|
| `disk-encryption` | 要求磁盘加密已启用 |
| `firewall` | 要求主机防火墙处于活跃状态 |
| `patch-management` | 要求操作系统补丁为最新版本 |
| `anti-malware` | 要求 AV/EDR 正在运行 |

## 外部参考

- [Prisma Access SASE API](https://pan.dev/sase/api/)
- [Prisma Access 配置指南](https://docs.paloaltonetworks.com/prisma-access)
- [SASE 认证](https://pan.dev/sase/docs/getstarted/)

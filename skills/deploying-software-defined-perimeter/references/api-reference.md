# 软件定义边界 — API 参考

## 核心 SDP 概念

| 组件 | 描述 |
|-----------|-------------|
| SDP 控制器 | 管理认证和授权的中央策略引擎 |
| SDP 网关 | 执行访问策略，终止加密隧道 |
| SDP 客户端 | 执行单包授权（SPA）的终端用户代理 |
| SPA（单包授权） | 允许 TCP 连接之前的加密敲门机制 |

## Appgate SDP Admin API

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| POST | `/admin/login` | 认证并获取 Bearer 令牌 |
| GET | `/admin/sites` | 列出已配置的站点 |
| GET | `/admin/policies` | 列出访问策略 |
| GET | `/admin/entitlements` | 列出授权（资源访问规则） |
| GET | `/admin/appliances` | 列出 SDP 网关和控制器 |
| GET | `/admin/identity-providers` | 列出身份提供商 |
| POST | `/admin/entitlements` | 创建新授权 |

## 暗端口扫描

```python
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(5)
result = sock.connect_ex((host, port))  # 非零 = 端口暗（SDP 已执行）
```

## 双向 TLS 验证

```python
import ssl
ctx = ssl.create_default_context()
ctx.load_cert_chain("client.crt", "client.key")
with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
    s.connect((host, 443))
```

## SPA 数据包结构

| 字段 | 描述 |
|-------|-------------|
| 随机数据 | 16 字节随机填充 |
| 用户名 | SDP 客户端身份 |
| 时间戳 | 防止重放攻击 |
| HMAC | SHA-256 认证码 |

## 外部参考资料

- [Appgate SDP API 文档](https://sdphelp.appgate.com/adminguide/rest-api-guide.html)
- [CSA SDP 规范](https://cloudsecurityalliance.org/research/sdp/)
- [fwknop SPA 工具](https://www.cipherdyne.org/fwknop/)

# API 参考：执行欺骗技术部署

## Canary Tokens API（canarytokens.org）

| 端点 | 方法 | 描述 |
|------|------|------|
| `/generate` | POST | 生成新的诱饵令牌（DNS、HTTP、文件） |
| `/history` | GET | 获取令牌的告警历史记录 |
| `/manage` | GET | 列出所有已部署的令牌 |

## Thinkst Canary API

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/v1/canarytokens/create` | POST | 创建新的诱饵令牌 |
| `/api/v1/incidents/all` | GET | 列出所有已触发的事件 |
| `/api/v1/device/list` | GET | 列出已部署的 Canary 设备 |

## 蜜罐组件（stdlib）

| 模块 | 描述 |
|------|------|
| `http.server.HTTPServer` | HTTP 蜜罐监听器 |
| `socketserver.TCPServer` | 通用 TCP 蜜罐 |
| `secrets.token_hex()` | 生成唯一令牌 ID |
| `hashlib.sha256()` | 对诱饵文件内容进行哈希以保证完整性 |

## 关键库

- **secrets**（stdlib）：密码学安全的令牌生成
- **http.server**（stdlib）：HTTP 蜜罐服务器实现
- **socket**（stdlib）：TCP/UDP 蜜罐监听器
- **hashlib**（stdlib）：诱饵文件完整性哈希
- **threading**（stdlib）：在后台线程中运行蜜罐服务

## 诱饵令牌类型

| 类型 | 部署位置 | 告警触发条件 |
|------|----------|-------------|
| 凭据（Credential） | AD、LSASS、配置文件 | 任何认证尝试 |
| 诱饵文件（Canary File） | 网络共享、端点 | 文件打开/读取访问 |
| DNS 令牌（DNS Token） | 文档、脚本 | DNS 解析 |
| AWS 密钥（AWS Key） | 代码仓库、配置文件 | 使用该密钥调用 AWS API |
| HTTP 令牌（HTTP Token） | 文档、电子邮件 | HTTP GET 请求 |

## 配置

| 变量 | 描述 |
|------|------|
| `CANARY_API_KEY` | Thinkst Canary API 密钥 |
| `CANARY_DOMAIN` | 用于令牌回调的 Canary DNS 域名 |
| `HONEYPOT_PORT` | HTTP 蜜罐监听端口 |

## 参考资料

- [Canarytokens.org](https://canarytokens.org/)
- [Thinkst Canary](https://canary.tools/)
- [MITRE ATT&CK D3FEND - Decoy](https://d3fend.mitre.org/technique/d3f:Decoy/)
- [OpenCanary](https://github.com/thinkst/opencanary)

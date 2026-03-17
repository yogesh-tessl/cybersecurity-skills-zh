# API 参考：测试 WebSocket API 安全

## WebSocket 攻击面

| 攻击方式 | 严重程度 | 描述 |
|---------|---------|------|
| CSWSH | 严重 | 通过 Origin 头部实施跨站 WebSocket 劫持 |
| 无认证 | 高 | 无凭据即可建立连接 |
| 频道授权绕过 | 高 | 订阅特权频道 |
| 消息注入 | 中 | payload 中的 SQL/XSS/命令注入 |
| 消息泛洪 | 中 | 通过快速发送消息实施 DoS |
| 原型污染 | 中 | JSON 消息中的 `__proto__` payload |

## WebSocket 握手头部

| 头部 | 方向 | 用途 |
|------|------|------|
| Upgrade: websocket | 请求 | 协议升级请求 |
| Connection: Upgrade | 请求 | 连接类型变更 |
| Sec-WebSocket-Key | 请求 | 客户端握手 nonce |
| Sec-WebSocket-Version | 请求 | 协议版本（13） |
| Sec-WebSocket-Accept | 响应 | 服务器握手确认 |
| Origin | 请求 | CSWSH 校验目标 |

## 注入 Payload 分类

| 分类 | 示例 |
|------|------|
| 管理员操作 | `{"action":"admin","data":"test"}` |
| 路径遍历 | `{"channel":"../admin"}` |
| XSS | `<script>alert(1)</script>` |
| SQL 注入 | `' OR 1=1 --` |
| 原型污染 | `{"__proto__":{"isAdmin":true}}` |
| 超大消息 | 100KB 以上的 payload |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `websockets` | >=10.0 | 异步 WebSocket 客户端 |
| `asyncio` | stdlib | 异步事件循环 |
| `requests` | >=2.28 | HTTP 升级头部检查 |
| `json` | stdlib | 消息/报告序列化 |

## 参考资料

- OWASP WebSocket 测试指南: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/10-Testing_WebSockets
- PortSwigger WebSocket: https://portswigger.net/web-security/websockets
- RFC 6455: https://www.rfc-editor.org/rfc/rfc6455

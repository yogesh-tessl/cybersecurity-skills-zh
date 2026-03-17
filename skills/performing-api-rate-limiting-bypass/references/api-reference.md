# API 限速绕过 — API 参考

## 依赖库

| 库 | 安装方式 | 用途 |
|---------|---------|---------|
| requests | `pip install requests` | 带自定义请求头的 HTTP 请求发送 |

## 限速响应头

| 请求头 | 描述 |
|--------|-------------|
| `X-RateLimit-Limit` | 每时间窗口最大请求数 |
| `X-RateLimit-Remaining` | 窗口内剩余可用请求数 |
| `X-RateLimit-Reset` | 限制重置的时间戳 |
| `Retry-After` | 重试前需等待的秒数 |
| `RateLimit-Policy` | IETF 草案限速策略 |

## IP 欺骗绕过请求头

| 请求头 | 描述 |
|--------|-------------|
| `X-Forwarded-For` | 标准代理转发请求头 |
| `X-Real-IP` | NGINX 真实客户端 IP |
| `X-Originating-IP` | 客户端原始 IP |
| `X-Client-IP` | 客户端 IP 标识符 |
| `True-Client-IP` | Akamai/CDN 客户端 IP |
| `CF-Connecting-IP` | Cloudflare 客户端 IP |
| `Forwarded` | RFC 7239 转发请求头 |

## 绕过技术

| 技术 | 描述 | 严重性 |
|-----------|-------------|----------|
| 请求头 IP 轮换 | 每次请求轮换 X-Forwarded-For | 高 |
| HTTP 方法切换 | GET 被限速但 POST 未被限速 | 中 |
| 路径变形 | `/api/users` vs `/api/users/` | 中 |
| 大小写变换 | `/API/Users` vs `/api/users` | 中 |
| URL 编码 | 使用 `%2Fapi%2Fusers` 替代 `/api/users` | 中 |
| 空字节注入 | 在 URL 路径追加 `%00` | 高 |
| API 版本切换 | `/v1/users` vs `/v2/users` | 中 |
| 参数污染 | 重复查询参数 | 中 |

## OWASP API4:2023 — 无限制资源消耗

| 风险 | 描述 |
|------|-------------|
| 缺少限速 | 敏感端点无节流 |
| 仅限 IP 限制 | 可通过请求头欺骗绕过 |
| 无基于认证的限制 | 限速与 IP 而非用户绑定 |
| 执行不一致 | 不同方法/版本的限制不同 |

## 外部参考

- [OWASP API 安全 Top 10](https://owasp.org/API-Security/)
- [IETF 限速请求头字段](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
- [HackTricks 限速绕过](https://book.hacktricks.xyz/pentesting-web/rate-limit-bypass)

# API 参考：安全头审计

## 检查的安全头

| 头部 | 推荐值 | 用途 |
|--------|------------------|---------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | 强制 HTTPS |
| `Content-Security-Policy` | `script-src 'self' 'nonce-{random}'` | 限制资源加载 |
| `X-Frame-Options` | `DENY` | 防止点击劫持 |
| `X-Content-Type-Options` | `nosniff` | 防止 MIME 嗅探 |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | 控制引用者泄漏 |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | 限制浏览器功能 |

## Cookie 安全属性

| 属性 | 描述 |
|-----------|-------------|
| `Secure` | 仅通过 HTTPS 发送 |
| `HttpOnly` | JavaScript 不可访问 |
| `SameSite=Strict` | 不发送跨站 Cookie |
| `Path=/` | 限制 Cookie 范围 |

## 在线扫描器

| 工具 | URL | 描述 |
|------|-----|-------------|
| SecurityHeaders.com | https://securityheaders.com/ | 字母评级评估 |
| Mozilla Observatory | https://observatory.mozilla.org/ | 综合评分 |
| CSP Evaluator | https://csp-evaluator.withgoogle.com/ | CSP 弱点分析 |
| Hardenize | https://www.hardenize.com/ | TLS 和头部监控 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | 获取 HTTP 响应头 |
| `re` | 标准库 | 解析 CSP 指令和 HSTS 值 |

## 参考资料

- OWASP 安全头：https://owasp.org/www-project-secure-headers/
- MDN 安全头：https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers
- HSTS 预加载：https://hstspreload.org/
- CSP 参考：https://content-security-policy.com/

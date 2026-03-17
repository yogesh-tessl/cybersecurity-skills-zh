# API 参考：执行 CSRF 攻击模拟

## 用于 CSRF 保护的 HTTP 头

| 头部 | 描述 |
|--------|-------------|
| `Set-Cookie: SameSite=Strict` | 防止 Cookie 在跨站请求中发送 |
| `Set-Cookie: SameSite=Lax` | 仅允许在顶层 GET 导航时携带 Cookie |
| `X-CSRF-Token` | 携带 CSRF 令牌的自定义头部 |
| `Origin` | 浏览器在跨域 POST 请求时发送 |
| `Referer` | 表明请求的来源页面 |

## CSRF 令牌模式（HTML）

| 模式 | 框架 |
|---------|-----------|
| `<input name="csrf_token" value="...">` | 通用 |
| `<input name="csrfmiddlewaretoken">` | Django |
| `<input name="authenticity_token">` | Ruby on Rails |
| `<input name="__RequestVerificationToken">` | ASP.NET |
| `<meta name="csrf-token" content="...">` | Rails/Laravel meta 标签 |

## requests 库

| 方法 | 描述 |
|--------|-------------|
| `session.get(url)` | 获取页面以提取 CSRF 令牌 |
| `session.post(url, data)` | 带/不带 CSRF 令牌提交表单 |
| `session.cookies` | 访问会话 Cookie 进行 SameSite 分析 |

## 关键库

- **requests**（`pip install requests`）：带会话 Cookie 管理的 HTTP 客户端
- **beautifulsoup4**（`pip install beautifulsoup4`）：解析 HTML 表单并提取令牌
- **selenium**（可选）：带完整 JS 执行的基于浏览器的 CSRF 测试

## PoC 生成

| 元素 | 用途 |
|---------|---------|
| `<form action="target" method="POST">` | 跨域表单提交 |
| `<input type="hidden">` | 预填充的表单参数 |
| `document.getElementById().submit()` | 页面加载时自动提交 |
| `<img src="target?action=delete">` | 通过图片标签的基于 GET 的 CSRF |

## OWASP 测试指南

| 测试 ID | 描述 |
|---------|-------------|
| WSTG-SESS-05 | 跨站请求伪造测试 |

## 参考资料

- [OWASP CSRF 防御速查表](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PortSwigger CSRF](https://portswigger.net/web-security/csrf)
- [MDN SameSite Cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- [Burp Suite CSRF PoC 生成器](https://portswigger.net/burp/documentation/desktop/tools/engagement-tools/generate-csrf-poc)

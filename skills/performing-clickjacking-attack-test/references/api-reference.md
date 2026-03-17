# API 参考：执行点击劫持攻击测试

## HTTP 安全头

| 头部 | 值 | 描述 |
|--------|--------|-------------|
| `X-Frame-Options` | `DENY`、`SAMEORIGIN`、`ALLOW-FROM uri` | 传统框架嵌入控制 |
| `Content-Security-Policy: frame-ancestors` | `'none'`、`'self'`、URLs | 基于 CSP 的现代框架控制 |

## requests 库

| 方法 | 描述 |
|--------|-------------|
| `requests.get(url, allow_redirects=True)` | 获取页面并跟随重定向 |
| `response.headers.get("X-Frame-Options")` | 提取框架保护头 |
| `response.headers.get("Content-Security-Policy")` | 提取 CSP 头 |

## PoC HTML 元素

| 元素 | 用途 |
|---------|---------|
| `<iframe src="target" style="opacity:0">` | 不可见目标框架覆盖层 |
| `<div class="decoy">` | 框架下方的可见诱饵内容 |
| `sandbox` 属性 | 绕过 iframe 上的 JS 框架破坏 |

## JavaScript 框架破坏模式

| 模式 | 描述 |
|---------|-------------|
| `top.location !== self.location` | 检查页面是否被嵌入框架 |
| `window.top !== window.self` | 替代框架检测方法 |
| `parent.frames.length > 0` | 检查父框架 |

## 关键库

- **requests**（`pip install requests`）：用于头部分析的 HTTP 客户端
- **selenium**（可选）：用于 JS 框架破坏验证的基于浏览器的测试
- **beautifulsoup4**（可选）：解析 HTML 中嵌入的框架破坏脚本

## 配置

| 变量 | 描述 |
|----------|-------------|
| 目标 URL | 经授权的目标应用程序 URL |
| 端点路径 | 要测试的应用程序路径（登录、设置、管理） |

## OWASP 测试指南

| 测试 ID | 描述 |
|---------|-------------|
| WSTG-CLNT-09 | 点击劫持测试 |

## 参考资料

- [OWASP 点击劫持防御速查表](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [MDN X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options)
- [MDN CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors)
- [PortSwigger 点击劫持](https://portswigger.net/web-security/clickjacking)

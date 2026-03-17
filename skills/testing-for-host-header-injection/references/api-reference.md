# API 参考：测试 Host 头部注入

## 替代 Host 头部

| 头部 | 说明 |
|--------|-------------|
| `X-Forwarded-Host` | 代理设置的原始主机 |
| `X-Host` | 替代 Host 头部 |
| `X-Forwarded-Server` | 转发服务器名称 |
| `X-HTTP-Host-Override` | Host 覆盖 |
| `Forwarded: host=` | RFC 7239 转发头部 |
| `X-Original-URL` | URL 重写覆盖 |

## 攻击场景

| 攻击 | 严重性 | 影响 |
|--------|----------|--------|
| 密码重置中毒 | Critical | 通过中毒链接窃取 Token |
| Web 缓存投毒 | Critical | 通过缓存响应实现存储型 XSS |
| 通过 Host 实现 SSRF | High | 访问内部服务 |
| 虚拟主机绕过 | Medium | 访问其他虚拟主机 |
| 开放重定向 | Medium | 通过重定向实施网络钓鱼 |

## 测试技术

| 技术 | 载荷示例 |
|-----------|----------------|
| 直接 Host 覆盖 | `Host: evil.com` |
| 替代头部 | `X-Forwarded-Host: evil.com` |
| 端口注入 | `Host: target.com:@evil.com` |
| 双重 Host | 两个 Host 头部 |
| 绝对 URL | `GET http://target.com/ Host: evil.com` |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | 带自定义头部的 HTTP 请求 |
| `json` | stdlib | 报告生成 |

## 参考资料

- PortSwigger Host 头部：https://portswigger.net/web-security/host-header
- OWASP Host 头部：https://owasp.org/www-project-web-security-testing-guide/

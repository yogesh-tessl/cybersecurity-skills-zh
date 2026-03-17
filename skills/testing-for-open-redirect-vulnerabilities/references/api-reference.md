# API 参考：测试开放重定向漏洞

## 常见重定向参数

| 参数 | 使用场景 |
|-----------|---------|
| url, redirect, redirect_uri | OAuth/登录流程 |
| next, return, returnTo | 认证后重定向 |
| goto, target, dest | 导航 |
| continue, forward, callback | 多步骤流程 |

## 绕过技术

| 技术 | Payload | 绕过类型 |
|-----------|---------|-------------|
| 协议相对 | `//evil.com` | 省略协议 |
| 反斜杠 | `/\evil.com` | 解析器混淆 |
| @ 符号 | `target.com@evil.com` | URL 授权 |
| 子域名 | `target.com.evil.com` | 域名混淆 |
| 片段 | `evil.com#target.com` | 片段绕过 |
| URL 编码 | `evil%2Ecom` | 编码的点 |
| CRLF | `/%0d/evil.com` | 头部注入 |

## HTTP 重定向代码

| 代码 | 说明 | 可缓存 |
|------|-------------|--------|
| 301 | 永久移动 | 是 |
| 302 | 已找到 | 否 |
| 303 | 查看其他 | 否 |
| 307 | 临时重定向 | 否 |
| 308 | 永久重定向 | 是 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | HTTP 重定向测试 |
| `urllib.parse` | stdlib | URL 解析和编码 |
| `json` | stdlib | 报告生成 |

## 参考资料

- OWASP 未验证重定向：https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- PortSwigger 开放重定向：https://portswigger.net/kb/issues/00500100_open-redirection-reflected

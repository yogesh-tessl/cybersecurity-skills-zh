# API 参考：测试 OAuth2 实现缺陷

## OAuth 2.0 授权类型

| 授权类型 | 使用场景 | 风险级别 |
|---------|---------|---------|
| 授权码（Authorization Code） | 服务端应用 | 低（配合 PKCE） |
| 授权码 + PKCE | 移动/SPA 应用 | 低 |
| 隐式（Implicit） | 旧版 SPA | 高（已废弃） |
| 客户端凭据（Client Credentials） | 机器间通信 | 中 |
| 资源所有者密码（Resource Owner Password） | 旧系统迁移 | 高 |

## OAuth 攻击面

| 攻击方式 | 严重程度 | 攻击向量 |
|---------|---------|---------|
| 重定向 URI 绕过 | 严重 | 子域名、路径遍历、编码 |
| 缺少 state 参数 | 高 | 基于 CSRF 的账户关联 |
| PKCE 绕过 | 高 | 授权码拦截 |
| Scope 提升 | 高 | 请求未授权权限 |
| 授权码复用 | 高 | 重放授权码 |
| URL 片段中的令牌 | 中 | Referer 头部泄露 |
| 隐式流程 | 中 | 令牌暴露在浏览器历史记录中 |

## 重定向 URI 绕过技术

| 技术 | 示例 |
|------|------|
| 子域名追加 | `redirect.com.evil.com` |
| 路径遍历 | `redirect.com/../evil.com` |
| @符号混淆 | `redirect.com@evil.com` |
| 片段绕过 | `redirect.com%23@evil.com` |
| 查询参数注入 | `redirect.com?next=evil.com` |
| HTTP 降级 | 使用 `http://` 替代 `https://` |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | HTTP OAuth 流程测试 |
| `secrets` | stdlib | state/nonce 生成 |
| `urllib.parse` | stdlib | URL 参数编码 |
| `hashlib` | stdlib | PKCE code challenge 计算 |

## 参考资料

- OAuth 2.0 安全最佳实践: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics
- PortSwigger OAuth: https://portswigger.net/web-security/oauth
- RFC 6749: https://www.rfc-editor.org/rfc/rfc6749
- RFC 7636 (PKCE): https://www.rfc-editor.org/rfc/rfc7636

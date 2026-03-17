# OAuth 2.0 授权流程 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| requests | `pip install requests` | 用于 OAuth 端点的 HTTP 客户端 |
| authlib | `pip install authlib` | 完整的 OAuth 2.0 / OIDC 客户端库 |
| PyJWT | `pip install PyJWT[crypto]` | JWT 令牌验证和检查 |

## OIDC 发现端点

```
GET {issuer}/.well-known/openid-configuration
```

返回：authorization_endpoint、token_endpoint、jwks_uri、支持的授权类型、范围。

## OAuth 2.0 授权类型

| 授权类型 | 使用场景 | 安全性 |
|------------|----------|----------|
| authorization_code | 服务端应用 | 推荐配合 PKCE |
| client_credentials | 机器间通信 | 仅限服务账户 |
| implicit | （已废弃）SPA | 避免使用——令牌在 URL 片段中 |
| password | （已废弃）旧版 | 避免使用——凭据暴露给客户端 |
| urn:ietf:params:oauth:grant-type:device_code | IoT/CLI | 经批准用于有限输入设备 |

## 安全最佳实践

| 实践 | RFC |
|----------|-----|
| PKCE（授权码交换证明密钥） | RFC 7636 |
| 令牌绑定 | RFC 8471 |
| DPoP（持有证明） | RFC 9449 |
| 发送方约束令牌 | OAuth 2.0 安全 BCP |

## 外部参考

- [RFC 6749 OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 7636 PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [OAuth 2.0 安全 BCP](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics)
- [authlib 文档](https://docs.authlib.org/)

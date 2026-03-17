# API 参考：测试 JSON Web Token 漏洞

## JWT 攻击类型

| 攻击 | 严重性 | 说明 |
|--------|----------|-------------|
| alg:none 绕过 | Critical | 移除签名验证 |
| 弱 HMAC 密钥 | Critical | 暴力破解签名密钥 |
| 算法混淆 | Critical | RS256 -> HS256 使用公钥 |
| kid 注入 | High | kid 中的路径遍历/SQLi |
| jku 欺骗 | High | 将 JWKS 指向攻击者服务器 |
| 声明篡改 | High | 不重新签名修改 role/sub |
| 缺少 exp | High | Token 永不过期 |

## JWT 结构

| 部分 | 内容 | 示例 |
|------|---------|---------|
| Header | 算法、类型、kid | `{"alg":"HS256","typ":"JWT"}` |
| Payload | 声明（sub、exp、iat、iss） | `{"sub":"1001","role":"user"}` |
| Signature | HMAC 或 RSA 签名 | Base64url 编码 |

## JWT 测试工具

| 工具 | 用途 |
|------|---------|
| jwt_tool | 12+ 种 JWT 测试攻击模式 |
| hashcat -m 16500 | GPU JWT HMAC 密钥破解 |
| Burp JWT Editor | 交互式 JWT 操控 |
| jwt.io | 在线 JWT 解码器 |
| john | 基于 CPU 的 JWT 密钥破解 |

## 标准声明

| 声明 | 必填 | 用途 |
|-------|----------|---------|
| iss | 是 | 发行者标识符 |
| sub | 是 | 主体（用户 ID） |
| aud | 是 | 预期受众 |
| exp | 是 | 过期时间 |
| iat | 推荐 | 发行时间 |
| nbf | 可选 | 不早于时间 |
| jti | 可选 | JWT ID（防重放） |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `base64` | stdlib | JWT 编解码 |
| `hmac` | stdlib | HMAC 签名生成 |
| `hashlib` | stdlib | 哈希函数 |
| `json` | stdlib | JSON 解析 |
| `requests` | >=2.28 | 针对 API 测试 Token |

## 参考资料

- jwt_tool：https://github.com/ticarpi/jwt_tool
- PortSwigger JWT：https://portswigger.net/web-security/jwt
- RFC 7519：https://www.rfc-editor.org/rfc/rfc7519

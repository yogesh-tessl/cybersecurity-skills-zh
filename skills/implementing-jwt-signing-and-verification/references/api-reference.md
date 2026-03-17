# API 参考：实现 JWT 签名与验证

## PyJWT 库

```python
import jwt
# 使用 HS256 签名
token = jwt.encode({"sub": "user1", "exp": time.time() + 3600}, "secret", algorithm="HS256")
# 验证
payload = jwt.decode(token, "secret", algorithms=["HS256"])
# 使用 RS256 签名
token = jwt.encode(payload, private_key, algorithm="RS256")
payload = jwt.decode(token, public_key, algorithms=["RS256"])
```

## JWT 算法

| 算法 | 类型 | 密钥大小 | 使用场景 |
|------|------|---------|---------|
| HS256 | HMAC | 256 位密钥 | 内部服务 |
| RS256 | RSA | 2048+ 位 | 公开验证 |
| ES256 | ECDSA | P-256 曲线 | 紧凑令牌 |
| EdDSA | Ed25519 | 256 位 | 高性能 |
| none | - | - | 生产环境中绝对不要使用 |

## 标准 JWT 声明（RFC 7519）

| 声明 | 类型 | 描述 |
|------|------|------|
| `iss` | 字符串 | 签发者 |
| `sub` | 字符串 | 主题 |
| `aud` | 字符串/数组 | 受众 |
| `exp` | 数字日期 | 过期时间 |
| `nbf` | 数字日期 | 生效时间 |
| `iat` | 数字日期 | 签发时间 |
| `jti` | 字符串 | JWT ID（唯一标识）|

## 常见 JWT 攻击

| 攻击 | 描述 | 缓解措施 |
|------|------|---------|
| 算法混淆 | 将 RS256 切换为 HS256 | 使用明确的算法白名单 |
| none 算法 | 删除签名 | 拒绝 alg=none |
| JKU/JWK 注入 | 注入攻击者密钥 | 忽略 JKU/JWK 头部 |
| 令牌重放 | 重用有效令牌 | 使用 jti + 短过期时间 |

### 参考文档

- RFC 7519 (JWT): https://datatracker.ietf.org/doc/html/rfc7519
- PyJWT: https://pyjwt.readthedocs.io/
- jose (JavaScript): https://github.com/panva/jose
- JWT.io Debugger: https://jwt.io/

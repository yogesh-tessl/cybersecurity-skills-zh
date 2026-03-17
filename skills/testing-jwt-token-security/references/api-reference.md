# API 参考：测试 JWT 令牌安全性

## PyJWT 库

### 安装
```bash
pip install pyjwt
```

### 编码（创建 JWT）
```python
import jwt

# 使用 HS256 编码
token = jwt.encode(payload, secret, algorithm="HS256")

# 使用 RS256 编码
token = jwt.encode(payload, private_key, algorithm="RS256")
```

### 解码（验证 JWT）
```python
# 验证并解码
decoded = jwt.decode(token, secret, algorithms=["HS256"])

# 不验证签名地解码（测试用）
decoded = jwt.decode(token, options={"verify_signature": False})
```

### 支持的算法
| 算法 | 类型 | 描述 |
|------|------|------|
| HS256 | HMAC | 带 SHA-256 的 HMAC |
| HS384 | HMAC | 带 SHA-384 的 HMAC |
| HS512 | HMAC | 带 SHA-512 的 HMAC |
| RS256 | RSA | 带 SHA-256 的 RSASSA-PKCS1-v1_5 |
| RS384 | RSA | 带 SHA-384 的 RSASSA-PKCS1-v1_5 |
| ES256 | ECDSA | 带 P-256 和 SHA-256 的 ECDSA |

## JWT 攻击类型
| 攻击 | 描述 | 测试方法 |
|------|------|---------|
| 算法 None | 将 alg 设置为 none，移除签名 | 手动构造或使用 jwt_tool -X a |
| 算法混淆 | 用 RSA 公钥作为 HMAC 密钥 | jwt_tool -X k -pk public_key.pem |
| HMAC 暴力破解 | 破解弱 HS256/HS384/HS512 密钥 | hashcat -m 16500 或 jwt_tool -C |
| JKU 注入 | 指向攻击者控制的 JWKS | jwt_tool -X s -ju attacker_url |
| KID 注入 | kid 头部中的 SQL 注入或路径遍历 | jwt_tool -I -hc kid -hv payload |
| 声明篡改 | 修改载荷声明以提升权限 | jwt_tool -T 配合已知密钥 |
| 已过期令牌重用 | 测试是否接受已过期令牌 | 使用过去的 exp 值创建令牌 |
| 无吊销机制 | 注销后令牌仍有效 | 注销后重用令牌 |

## JWT 结构
```
Header.Payload.Signature
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature
```

## 标准声明
| 声明 | 名称 | 描述 |
|------|------|------|
| iss | 颁发方（Issuer） | 颁发 JWT 的主体 |
| sub | 主题（Subject） | JWT 所针对的主体 |
| aud | 受众（Audience） | JWT 的目标接收方 |
| exp | 过期时间（Expiration） | JWT 的过期时间（Unix 时间戳） |
| nbf | 生效时间（Not Before） | JWT 开始有效的时间 |
| iat | 签发时间（Issued At） | JWT 的签发时间 |
| jti | JWT ID | JWT 的唯一标识符 |

## 参考资料
- PyJWT 文档: https://pyjwt.readthedocs.io/
- jwt_tool: https://github.com/ticarpi/jwt_tool
- JWT 规范 RFC 7519: https://tools.ietf.org/html/rfc7519
- PortSwigger JWT 攻击: https://portswigger.net/web-security/jwt

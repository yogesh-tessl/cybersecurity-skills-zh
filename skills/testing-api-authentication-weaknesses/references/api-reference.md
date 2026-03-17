# API 参考：测试 API 认证弱点

## JWT 安全检查

| 检查项 | 严重性 | 描述 |
|--------|--------|------|
| alg:none | 严重 | 签名验证被绕过 |
| 弱 HMAC 密钥 | 严重 | 可暴力破解的签名密钥 |
| 无 exp 声明 | 高 | 令牌永不过期 |
| 长 TTL（>24h） | 中 | 令牌有效期过长 |
| 载荷含敏感数据 | 高 | JWT 声明中存在 PII |
| 缺少 iss/aud 声明 | 中 | 令牌范围模糊 |

## OWASP API2:2023 测试点

| 测试 | 类别 |
|------|------|
| 未认证端点访问 | 缺少认证中间件 |
| JWT alg:none 绕过 | 令牌验证失效 |
| JWT 密钥暴力破解 | 弱加密密钥 |
| 登出后令牌复用 | 缺少令牌吊销 |
| 刷新令牌轮换 | 会话管理 |
| 账户枚举 | 信息泄露 |
| 密码策略绕过 | 弱凭据控制 |

## 常见 JWT HMAC 密钥

| 密钥 | 类型 |
|------|------|
| `secret` | 默认值 |
| `your-256-bit-secret` | JWT.io 示例 |
| `jwt_secret` | 惯例命名 |
| `changeme` | 占位符 |

## JWT 攻击工具

| 工具 | 用途 |
|------|------|
| jwt_tool | JWT 测试，支持 12+ 攻击模式 |
| hashcat -m 16500 | GPU JWT 密钥暴力破解 |
| Burp JWT Editor | 交互式 JWT 操作 |
| Nuclei | 认证绕过模板 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | HTTP API 调用 |
| `base64` | 标准库 | JWT 解码 |
| `hmac` | 标准库 | HMAC 签名测试 |
| `hashlib` | 标准库 | 哈希函数 |

## 参考资料

- OWASP API Security Top 10：https://owasp.org/API-Security/
- JWT 最佳实践 RFC 8725：https://www.rfc-editor.org/rfc/rfc8725
- jwt_tool：https://github.com/ticarpi/jwt_tool

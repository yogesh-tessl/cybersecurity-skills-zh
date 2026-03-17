# API 参考：测试移动应用 API 认证

## 常见移动端认证端点

| 端点 | 方法 | 用途 |
|------|------|------|
| /api/v1/login | POST | 用户名/密码认证 |
| /api/v1/register | POST | 新账户创建 |
| /api/v1/token | POST | OAuth Token 交换 |
| /api/v1/refresh | POST | Token 刷新流程 |
| /api/v1/logout | POST | 会话终止 |
| /api/v1/verify-otp | POST | MFA 验证码验证 |
| /api/v1/me | GET | 当前用户信息 |

## 移动端特定 JWT 声明

| 声明 | 用途 | 安全影响 |
|------|------|---------|
| device_id / did | 将 Token 绑定到设备 | 防止 Token 在不同设备间被盗用 |
| platform | iOS/Android 标识符 | 启用基于平台的策略 |
| app_version | 客户端版本追踪 | 基于版本的功能访问控制 |
| exp | Token 过期时间 | 缺失则意味着永久访问权限 |

## 测试分类

| 测试项 | 严重程度 | 描述 |
|--------|---------|------|
| 无认证访问 | Critical | 端点无需 Token 即可访问 |
| IDOR | Critical | 访问其他用户的资源 |
| 弱 JWT Secret | Critical | 爆破 HMAC 签名密钥 |
| 登出后 Token 复用 | High | 登出后 Token 仍有效 |
| 无速率限制 | High | 登录尝试次数不受限 |
| 缺少设备绑定 | Medium | Token 可在任意设备上使用 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | HTTP API 测试 |
| `base64` | 标准库 | JWT 解码 |
| `hmac` | 标准库 | HMAC 签名验证 |
| `hashlib` | 标准库 | JWT 哈希函数 |

## 参考资料

- OWASP Mobile Top 10：https://owasp.org/www-project-mobile-top-10/
- OWASP API Security Top 10：https://owasp.org/API-Security/
- MASVS 认证：https://mas.owasp.org/MASVS/05-MASVS-AUTH/

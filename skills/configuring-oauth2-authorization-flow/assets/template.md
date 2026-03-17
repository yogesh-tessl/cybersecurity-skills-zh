# OAuth 2.0 授权流配置模板

## 应用注册
| 字段 | 值 |
|-------|-------|
| 应用名称 | |
| Client ID | |
| 客户端类型 | [ ] 公开（Public） [ ] 机密（Confidential） |
| 授权类型 | [ ] 授权码（Authorization Code） [ ] 客户端凭据（Client Credentials） [ ] 刷新令牌（Refresh Token） [ ] 设备码（Device Code） |
| PKCE 是否强制 | [ ] 是（OAuth 2.1 强制要求） |

## 重定向 URI 配置
| 环境 | URI | 状态 |
|-------------|-----|--------|
| 开发 | http://localhost:3000/callback | [ ] 已注册 |
| 预发布 | https://staging.example.com/callback | [ ] 已注册 |
| 生产 | https://app.example.com/callback | [ ] 已注册 |

**规则：**
- 仅精确匹配，不支持通配符
- 非 localhost URI 必须使用 HTTPS
- 每个 URI 必须明确注册

## Scope 设计
| Scope | 描述 | 敏感级别 |
|-------|-------------|-------------|
| openid | OpenID Connect 身份 | 低 |
| profile | 用户档案信息 | 低 |
| email | 用户邮箱地址 | 低 |
| read:users | 读取用户记录 | 中 |
| write:users | 修改用户记录 | 高 |
| admin:settings | 修改系统设置 | 严重 |

## 令牌配置
| 参数 | 值 | 理由 |
|-----------|-------|---------------|
| 访问令牌（Access Token）有效期 | 15 分钟 | 最小化暴露窗口 |
| 刷新令牌（Refresh Token）有效期 | 8 小时 | 与工作时间对齐 |
| 刷新令牌轮换 | 已启用 | 通过复用检测令牌盗用 |
| 刷新令牌绝对过期 | 24 小时 | 强制每日重认证 |
| ID 令牌有效期 | 5 分钟 | 仅用于初始认证 |
| 令牌格式 | JWT（已签名） | 支持无状态验证 |
| 签名算法 | RS256 | 非对称验证 |

## 安全检查清单
- [ ] 所有授权码流强制使用 PKCE
- [ ] 隐式授权（Implicit Grant）已禁用
- [ ] 资源所有者密码凭据（ROPC）授权已禁用
- [ ] state 参数已验证
- [ ] 精确重定向 URI 匹配已执行
- [ ] 刷新令牌轮换已启用
- [ ] 令牌吊销端点已激活
- [ ] 高安全 API 已启用 DPoP
- [ ] 敏感 scope 已配置用户授权界面
- [ ] 令牌自省端点已通过认证保护

## 客户端认证方式
| 方式 | 使用场景 | 安全级别 |
|--------|----------|---------------|
| none | 公开客户端（SPA、移动端） | 需要 PKCE |
| client_secret_basic | 服务端 Web 应用 | 中 |
| client_secret_post | 服务端 Web 应用 | 中 |
| private_key_jwt | 高安全服务 | 高 |
| tls_client_auth | 支持 mTLS 的服务 | 高 |

## 监控与告警
- [ ] 令牌签发速率监控
- [ ] 认证失败尝试追踪
- [ ] 刷新令牌复用检测告警
- [ ] Scope 提升尝试告警
- [ ] 异常 client_id 活动监控
- [ ] 令牌使用地理位置异常检测

# API 参考：使用 Okta 管理云身份

## Okta Users API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/users` | GET | 列出所有用户的状态和档案数据 |
| `/api/v1/users/{userId}` | GET | 获取用户档案和注册状态 |
| `/api/v1/users/{userId}/factors` | GET | 列出用户已注册的 MFA 因子 |
| `/api/v1/users/{userId}/lifecycle/deactivate` | POST | 停用用户账户 |
| `/api/v1/users/{userId}/lifecycle/suspend` | POST | 暂停用户账户 |

## Okta Applications API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/apps` | GET | 列出所有应用集成 |
| `/api/v1/apps/{appId}` | GET | 获取应用 SSO 配置（SAML/OIDC） |
| `/api/v1/apps/{appId}/users` | GET | 列出分配给应用的用户 |
| `/api/v1/apps/{appId}/groups` | GET | 列出分配给应用的组 |

## Okta Policies API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/policies?type=OKTA_SIGN_ON` | GET | 列出登录策略 |
| `/api/v1/policies?type=MFA_ENROLL` | GET | 列出 MFA 注册策略 |
| `/api/v1/policies/{policyId}/rules` | GET | 列出策略中的规则 |

## Okta Groups API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/groups` | GET | 列出所有组 |
| `/api/v1/groups/{groupId}/users` | GET | 列出组成员 |

## 关键库

- **okta** (`pip install okta`)：官方 Okta Python SDK，支持异步
- **okta-jwt-verifier**：验证 Okta 签发的 JWT 令牌
- **requests**：用于直接调用 Okta REST API 的 HTTP 客户端备选方案

## 配置

| 变量 | 描述 |
|----------|-------------|
| `OKTA_ORG_URL` | Okta 组织 URL（例如：`https://company.okta.com`） |
| `OKTA_API_TOKEN` | 具有 `okta.users.read`、`okta.apps.read` 权限的 API 令牌 |
| `OKTA_CLIENT_ID` | 用于服务间认证的 OAuth 应用客户端 ID |

## 速率限制

| 端点类别 | 速率限制 |
|-------------------|------------|
| `/api/v1/users` | 600 次请求/分钟 |
| `/api/v1/apps` | 600 次请求/分钟 |
| `/api/v1/logs` | 120 次请求/分钟 |

## 参考资料

- [Okta API 参考文档](https://developer.okta.com/docs/reference/api/)
- [Okta Python SDK](https://github.com/okta/okta-sdk-python)
- [Okta 安全最佳实践](https://developer.okta.com/docs/concepts/security-best-practices/)

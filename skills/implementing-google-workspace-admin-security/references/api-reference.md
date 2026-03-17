# API 参考：实施 Google Workspace 管理员安全

## 依赖库

### google-api-python-client + google-auth
- **安装**：`pip install google-api-python-client google-auth`
- **文档**：https://developers.google.com/admin-sdk/directory/reference/rest

## Admin SDK Directory API

| 方法 | 描述 |
|--------|-------------|
| `users().list(domain, projection="full")` | 列出具有完整配置文件的用户 |
| `users().get(userKey)` | 获取特定用户详情 |
| `users().update(userKey, body)` | 更新用户设置 |
| `users().list(query="isAdmin=true")` | 列出管理员用户 |
| `orgunits().list(customerId)` | 列出组织单元 |
| `roles().list(customer)` | 列出管理员角色 |
| `roleAssignments().list(customer)` | 列出角色分配 |

## Reports API（审计日志）

| 方法 | 描述 |
|--------|-------------|
| `activities().list(userKey, applicationName)` | 获取审计事件 |
| 应用程序名称：`login`、`admin`、`drive`、`token`、`mobile` |

## 安全相关的用户关键字段

| 字段 | 描述 |
|-------|-------------|
| `isEnrolledIn2Sv` | 用户已注册两步验证 |
| `isEnforcedIn2Sv` | 已应用 2SV 强制执行 |
| `isAdmin` | 超级管理员状态 |
| `isDelegatedAdmin` | 委托管理员状态 |
| `lastLoginTime` | 最后登录时间戳 |
| `recoveryEmail` | 恢复邮箱（如为外部邮箱则存在风险） |
| `recoveryPhone` | 恢复电话号码 |
| `isSuspended` | 账户已暂停 |

## 所需 OAuth 范围
- `admin.directory.user` — 用户管理
- `admin.directory.domain` — 域设置
- `admin.reports.audit.readonly` — 审计日志访问
- `admin.directory.orgunit` — 组织单元管理

## 登录事件名称
- `login_success` — 登录成功
- `login_failure` — 登录尝试失败
- `login_challenge` — 已发出 2FA 挑战
- `suspicious_login` — 被 Google 标记为可疑
- `account_disabled_password_leak` — 密码泄露

## 外部参考
- Admin SDK：https://developers.google.com/admin-sdk
- Workspace 安全最佳实践：https://support.google.com/a/answer/7587183
- CIS Google Workspace 基准：https://www.cisecurity.org/benchmark/google_workspace
- Reports API：https://developers.google.com/admin-sdk/reports/reference/rest

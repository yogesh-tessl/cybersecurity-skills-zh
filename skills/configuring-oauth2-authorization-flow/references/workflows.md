# OAuth 2.0 授权流程工作流程

## 工作流程 1：带 PKCE 的授权码流程（Authorization Code Flow with PKCE）

```
客户端                    授权服务器              资源服务器
  |                            |                         |
  |-- 生成 code_verifier ------|                         |
  |-- 计算 code_challenge -----|                         |
  |                            |                         |
  |--- 授权请求 ------------->|                         |
  |  (code_challenge, state)   |                         |
  |                            |-- 用户认证 ----------->|
  |                            |<- 用户同意 ------------|
  |<-- 授权码 + state ---------|                         |
  |                            |                         |
  |--- 令牌请求 ------------->|                         |
  |  (code + code_verifier)    |                         |
  |<-- 访问令牌 + 刷新令牌 ----|                         |
  |                            |                         |
  |--- API 请求（Bearer）------|------------------------>|
  |<-- API 响应 --------------|<------------------------|
```

### 逐步说明：
1. 客户端生成 `code_verifier`：43-128 位随机字符串（A-Z、a-z、0-9、-._~）
2. 客户端计算 `code_challenge = BASE64URL(SHA256(code_verifier))`
3. 客户端重定向到：`GET /authorize?response_type=code&client_id=xxx&redirect_uri=xxx&scope=xxx&state=随机值&code_challenge=xxx&code_challenge_method=S256`
4. 用户在授权服务器上完成认证和同意
5. 服务器重定向到：`redirect_uri?code=授权码&state=随机值`
6. 客户端验证 state 与原始值匹配
7. 客户端交换授权码：`POST /token`，携带 `grant_type=authorization_code&code=授权码&code_verifier=xxx&redirect_uri=xxx`
8. 服务器验证 SHA256(code_verifier) 与存储的 code_challenge 匹配
9. 服务器返回 access_token、refresh_token、id_token（若为 OIDC）

## 工作流程 2：客户端凭据流程（Client Credentials Flow，机器间通信）

```
服务 A                    授权服务器              服务 B（API）
  |                            |                         |
  |--- 令牌请求 ------------->|                         |
  |  (client_id, secret, scope)|                         |
  |<-- 访问令牌 --------------|                         |
  |                            |                         |
  |--- API 请求（Bearer）------|------------------------>|
  |<-- API 响应 --------------|<------------------------|
```

### 逐步说明：
1. 服务向授权服务器注册（client_id + client_secret）
2. 服务请求令牌：`POST /token`，携带 `grant_type=client_credentials&scope=api:read`
3. 授权服务器验证客户端凭据
4. 授权服务器返回 access_token（无刷新令牌，无用户上下文）
5. 服务使用 `Authorization: Bearer ACCESS_TOKEN` 调用 API

## 工作流程 3：带轮换的令牌刷新（Token Refresh with Rotation）

```
客户端                    授权服务器
  |                            |
  |--- 刷新请求 ------------->|
  |  (refresh_token_v1)        |
  |<-- 新访问令牌 ------------|
  |<-- 新刷新令牌 (v2) --------|
  |  (v1 已作废)               |
  |                            |
  |--- 刷新请求 ------------->|
  |  (refresh_token_v2)        |
  |<-- 新访问令牌 ------------|
  |<-- 新刷新令牌 (v3) --------|
  |                            |
  |--- 被盗用：重用 v1 ------->|
  |  （检测到：v1 被重用）     |
  |<-- 撤销所有令牌 -----------|
```

### 轮换检测：
- 每个刷新令牌仅限一次性使用
- 重用旧刷新令牌时，服务器检测到被盗用
- 该授权链中的所有令牌均被撤销
- 用户必须重新认证

## 工作流程 4：设备授权授予（Device Authorization Grant）

```
设备                      授权服务器              用户（浏览器）
  |                            |                         |
  |--- 设备授权请求 ---------->|                         |
  |<-- device_code,            |                         |
  |    user_code,              |                         |
  |    verification_uri -------|                         |
  |                            |                         |
  |-- 在屏幕显示 user_code --->|                         |
  |   给用户                   |                         |
  |                            |<-- 用户访问 URI --------|
  |                            |<-- 输入 user_code ------|
  |                            |<-- 认证 ---------------|
  |                            |<-- 同意 ---------------|
  |                            |                         |
  |--- 轮询令牌端点 ---------->|                         |
  |  (device_code)             |                         |
  |<-- 访问令牌 --------------|                         |
```

## 工作流程 5：令牌撤销（Token Revocation）

### 步骤：
1. 客户端发送撤销请求：`POST /revoke`，携带 `token=xxx&token_type_hint=refresh_token`
2. 授权服务器使令牌失效
3. 若刷新令牌被撤销，所有关联的访问令牌也同时失效
4. 服务器返回 200 OK，无论令牌是否有效（防止令牌探测）

## 工作流程 6：安全事件 - 令牌泄露响应

### 步骤：
1. 检测可疑令牌使用（异常 IP、不可能的地理位置移动）
2. 立即通过撤销端点撤销受影响令牌
3. 若刷新令牌泄露，撤销整个令牌家族
4. 强制受影响用户重新认证
5. 审计使用泄露令牌进行的所有 API 调用
6. 检查权限范围（Scope）提升尝试
7. 审查泄露会话的授权日志
8. 通知受影响用户和安全团队

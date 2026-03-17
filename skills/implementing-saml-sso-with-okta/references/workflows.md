# SAML SSO 实现工作流程

## 工作流程 1：SP 发起的 SSO 流程

```
用户 -> 服务提供商（Service Provider） -> Okta 身份提供商（IdP） -> 用户认证 -> Okta -> 服务提供商 -> 用户
```

### 详细步骤：
1. 用户访问服务提供商上的受保护资源
2. SP 检查是否存在会话——未找到
3. SP 生成 SAML AuthnRequest，包含：
   - Issuer（SP Entity ID）
   - AssertionConsumerServiceURL
   - NameIDPolicy（email 格式）
   - RequestID（用于 InResponseTo 验证）
4. SP 将用户重定向至 Okta SSO URL，携带 Base64 编码的 AuthnRequest
5. Okta 对用户进行认证（凭据、MFA（多因素认证）——如已配置）
6. Okta 生成 SAML Response，包含：
   - 使用 SHA-256 签名的断言
   - Subject NameID（用户标识符）
   - Conditions（NotBefore、NotOnOrAfter、AudienceRestriction）
   - AuthnStatement（认证上下文）
   - AttributeStatement（映射的用户属性）
7. Okta 将 SAML Response POST 至 SP 的 ACS URL
8. SP 验证 SAML Response：
   - 对照 Okta 证书验证 XML 签名
   - 检查 InResponseTo 是否匹配原始请求 ID
   - 验证时间条件（含时钟偏差容忍度）
   - 验证受众限制是否匹配 SP Entity ID
   - 检查认证上下文类
9. SP 提取用户身份和属性
10. SP 创建本地会话并授予访问权限

## 工作流程 2：IdP 发起的 SSO 流程

### 步骤：
1. 用户登录 Okta 控制台
2. 用户点击应用程序磁贴
3. Okta 生成未经请求的 SAML Response（无 InResponseTo）
4. Okta POST 至 SP 的 ACS URL
5. SP 验证断言（不进行 InResponseTo 检查）
6. SP 创建会话

### 安全说明：
IdP 发起的 SSO 安全性较低，因为无法验证 InResponseTo，更易遭受重放攻击。条件允许时请使用 SP 发起的流程。

## 工作流程 3：证书轮换

### 步骤：
1. 在 Okta 中生成新的 X.509 证书（Admin > Settings > Security）
2. 下载新证书（暂不设为活跃）
3. 将新证书与现有证书一同安装到 SP
4. 配置 SP 接受两个证书签名的断言
5. 在 Okta 中激活新证书
6. 监控认证失败情况
7. 验证期结束后，从 SP 移除旧证书
8. 在双方更新 SAML 元数据

### 时间表：
- 第 0 天：生成新证书并分发至 SP 团队
- 第 1-7 天：SP 安装新证书（双证书模式）
- 第 8 天：在 Okta 激活新证书
- 第 8-14 天：监控认证日志中的失败情况
- 第 15 天：从 SP 移除旧证书

## 工作流程 4：单点登出（SLO）

### 步骤：
1. 用户在 SP 发起登出
2. SP 生成 SAML LogoutRequest
3. SP 将 LogoutRequest 发送至 Okta SLO 端点
4. Okta 终止 IdP 会话
5. Okta 向会话中的所有其他 SP 发送 LogoutRequest
6. 各 SP 终止本地会话
7. Okta 向发起方 SP 发送 LogoutResponse
8. SP 向用户确认登出完成

## 工作流程 5：认证失败排查

### 诊断步骤：
1. 安装 SAML Tracer 浏览器插件
2. 重现失败的 SSO 尝试
3. 捕获 SAML AuthnRequest 和 Response
4. 检查常见问题：
   - **签名无效**：证书不匹配或 SHA-1 与 SHA-256 不一致
   - **受众不匹配**：SP Entity ID 与 Okta 配置不符
   - **时间条件失败**：时钟偏差超过配置的容忍值
   - **NameID 格式不匹配**：SP 期望不同格式
   - **属性缺失**：属性映射未配置
5. 查阅 Okta 系统日志了解错误详情
6. 验证 SP 元数据与 Okta 配置是否匹配

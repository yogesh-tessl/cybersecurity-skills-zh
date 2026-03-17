# Google Workspace SSO - 工作流程

## SSO 配置工作流程

```
1. 准备 IdP（身份提供商）
   ├── 在 IdP 中创建 Google Workspace SAML 应用
   ├── 配置 ACS URL：https://www.google.com/a/{domain}/acs
   ├── 配置 Entity ID：google.com/a/{domain}
   ├── 将 NameID 设置为用户邮箱地址
   ├── 映射必需属性（firstName、lastName）
   └── 下载 IdP 元数据（SSO URL、证书、entity ID）

2. 配置 Google Admin 控制台
   ├── 进入 安全 > 身份验证 > 使用第三方 IdP 的 SSO
   ├── 启用第三方 SSO
   ├── 输入来自 IdP 的登录页面 URL
   ├── 输入来自 IdP 的登出页面 URL
   ├── 上传 IdP 验证证书
   ├── 启用域专用发行者（domain-specific issuer）
   └── 保存配置

3. 分配 SSO 配置文件
   ├── 应用于整个组织，或
   ├── 应用于特定组织单元，或
   └── 应用于特定群组

4. 测试
   ├── 测试 IdP 发起的 SSO（从 IdP 门户登录）
   ├── 测试 SP 发起的 SSO（从 Google 页面登录）
   ├── 测试登出流程
   ├── 测试不在 IdP 中的用户（应失败）
   └── 测试超级管理员紧急绕过访问（应绕过 SSO）

5. 推广
   ├── 向用户传达变更
   ├── 应用于所有组织单元
   ├── 监控身份验证失败情况
   └── 为服务台提供故障排查指南
```

## 用户身份验证流程（SP 发起）

```
用户访问 mail.google.com/a/{domain}
    │
    ├── Google 识别联合域
    │
    ├── 携带 SAML AuthnRequest 重定向到 IdP
    │   URL: {IdP SSO URL}?SAMLRequest={base64编码}
    │
    ├── 用户在 IdP 完成身份验证：
    │   ├── 输入凭据
    │   ├── 完成 MFA 挑战
    │   └── IdP 验证目录信息
    │
    ├── IdP 生成 SAML Response：
    │   ├── 包含 NameID（邮箱）的断言
    │   ├── 身份验证上下文（MFA）
    │   ├── 使用 IdP 证书进行数字签名
    │   └── 可选加密
    │
    ├── 浏览器将 Response POST 到 Google ACS URL
    │
    ├── Google 验证：
    │   ├── 使用上传的证书验证签名
    │   ├── 断言未过期
    │   ├── Audience 与 entity ID 匹配
    │   ├── NameID 对应某个 Google Workspace 用户
    │   └── InResponseTo 与原始请求匹配
    │
    └── 用户成功登录 Google Workspace
```

## 证书续期工作流程

```
IdP 签名证书临近过期（到期前 30 天）
    │
    ├── 在 IdP 中生成新签名证书
    │
    ├── 将新证书上传到 Google Admin 控制台
    │   （Google 支持多个验证证书）
    │
    ├── 在 IdP 中将新证书设为主证书
    │
    ├── 验证 SSO 使用新证书仍正常工作
    │
    └── 确认无误后，从 Google Admin 控制台删除旧证书
```

## 故障排查工作流程

```
用户反馈 SSO 失败
    │
    ├── 检查 1：用户是否已在 IdP 中分配到 Google Workspace 应用？
    │   └── 否 → 在 IdP 中分配用户
    │
    ├── 检查 2：NameID 是否与用户 Google 邮箱完全一致？
    │   └── 否 → 修正 IdP 中的属性映射
    │
    ├── 检查 3：IdP 证书是否已过期？
    │   └── 是 → 上传续期证书
    │
    ├── 检查 4：IdP 与 Google 之间是否存在时钟偏差？
    │   └── 是 → 同步 IdP 服务器的 NTP（最大允许偏差 5 分钟）
    │
    ├── 检查 5：SAML 断言是否已正确签名？
    │   └── 否 → 确认 IdP 签名算法与上传的证书匹配
    │
    └── 检查 6：查看 IdP SAML 调试日志获取详细错误
```

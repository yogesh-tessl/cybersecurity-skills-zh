# 使用 SAML Azure AD 构建身份联合（Identity Federation）- 工作流程

## 联合配置工作流程

```
阶段 1：前置条件
    ├── 在 Azure AD 中验证域所有权
    ├── 安装并配置 Azure AD Connect 进行用户同步
    ├── 部署 AD FS 场（若使用本地联合）
    ├── 为联合端点获取公共 TLS 证书
    └── 为联合服务名配置 DNS

阶段 2：联合配置
    ├── 为 Azure AD 配置 AD FS 信赖方信任（Relying Party Trust）
    ├── 设置声明颁发规则（UPN、ImmutableID）
    ├── 将 Azure AD 域从托管模式转换为联合模式
    ├── 使用 Test-MgDomainFederationConfiguration 验证联合
    └── 通过联合流程测试用户登录

阶段 3：应用 SSO
    ├── 将 SaaS 应用添加到 Azure AD 企业应用
    ├── 为每个应用配置 SAML SSO
    ├── 映射用户属性和声明（Claims）
    ├── 测试每个应用的 SSO
    └── 为应用分配用户/组

阶段 4：安全加固
    ├── 启用条件访问策略（Conditional Access）
    ├── 在 AD FS 或 Azure AD 级别配置 MFA
    ├── 启用智能锁定和外网锁定
    ├── 设置证书自动轮换
    └── 将 AD FS 审计日志转发到 SIEM
```

## SAML 认证流程（联合域）

```
用户访问云应用
    │
    ├── 应用重定向到 Azure AD
    │   （Azure AD 作为应用的身份提供者 IdP）
    │
    ├── Azure AD 识别用户域为联合域
    │
    ├── Azure AD 将用户重定向到本地 AD FS
    │   （AD FS 是联合域的 IdP）
    │
    ├── AD FS 对用户进行 Active Directory 认证：
    │   ├── Kerberos（若在企业网络内）
    │   ├── 基于表单的认证（若为外部访问）
    │   └── MFA 挑战（若已配置）
    │
    ├── AD FS 颁发包含声明的 SAML 断言：
    │   ├── UPN（用户主体名）
    │   ├── ImmutableID（Base64 编码的 objectGUID）
    │   ├── 邮箱、显示名、组
    │   └── 使用令牌签名证书签名
    │
    ├── SAML 断言发布到 Azure AD
    │
    ├── Azure AD 验证断言：
    │   ├── 对已知 AD FS 证书验证签名
    │   ├── 将 ImmutableID 匹配到同步用户
    │   ├── 应用条件访问策略
    │   └── 为应用颁发 Azure AD 令牌
    │
    └── 用户访问云应用
```

## 故障转移工作流程（AD FS 中断）

```
AD FS 不可用
    │
    ├── 用户无法通过联合进行认证
    │
    ├── 选项 1：分阶段切换到托管认证
    │   ├── 启用密码哈希同步作为备用（应已处于活跃状态）
    │   ├── 使用 Azure AD 分阶段推出将组切换到托管认证
    │   └── 用户直接使用 Azure AD 认证（密码哈希）
    │
    ├── 选项 2：将域转换为托管
    │   ├── 运行：Convert-MgDomainToManaged（紧急程序）
    │   ├── 所有用户切换到 Azure AD 认证
    │   └── 需要密码哈希同步处于活跃状态
    │
    └── AD FS 恢复后：
        ├── 重新建立联合信任
        ├── 将域转换回联合模式
        └── 验证认证流程
```

## 证书轮换工作流程

```
AD FS 令牌签名证书临近过期
    │
    ├── 自动轮换已启用（推荐）：
    │   ├── AD FS 在过期前 20 天生成新证书
    │   ├── 新证书作为次要证书添加
    │   ├── Azure AD 通过元数据刷新自动获取
    │   ├── 过期时新证书晋升为主要证书
    │   └── 宽限期后移除旧证书
    │
    └── 手动轮换：
        ├── 在 AD FS 中生成新签名证书
        ├── 添加为次要证书：Set-AdfsCertificate ... -IsPrimary $false
        ├── 更新 Azure AD：Update-MgDomainFederationConfiguration
        ├── 等待复制完成（留出 24-48 小时）
        ├── 晋升为主要证书：Set-AdfsCertificate ... -IsPrimary $true
        └── 移除旧证书
```

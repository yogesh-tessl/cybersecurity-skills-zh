# Google Workspace SSO 实施模板

## 配置详情

| 设置 | 值 |
|---------|-------|
| Google Workspace 域名 | |
| ACS URL | `https://www.google.com/a/{domain}/acs` |
| 实体 ID | `google.com/a/{domain}` |
| IdP 名称 | Okta / Azure AD / ADFS / 其他 |
| IdP SSO URL | |
| IdP 注销 URL | |
| 证书到期日 | |

## 实施前检查清单

- [ ] 已确认 Google Workspace 超级管理员访问权限
- [ ] 已在 IdP 中为 Google Workspace 创建 SAML 应用
- [ ] 已导出 IdP 签名证书（X.509 PEM）
- [ ] 已映射用户属性（NameID = 邮件地址）
- [ ] 已在 IdP 中分配测试用户
- [ ] 已识别紧急超级管理员账户（绕过 SSO）

## 测试结果

| 测试用例 | 结果 | 备注 |
|-----------|--------|-------|
| SP 发起的 SSO（从 Google 登录） | 通过/失败 | |
| IdP 发起的 SSO（从 IdP 门户） | 通过/失败 | |
| 用户不在 IdP 中（访问被拒） | 通过/失败 | |
| 注销流程 | 通过/失败 | |
| 超级管理员绕过 | 通过/失败 | |
| IdP 处的 MFA 强制执行 | 通过/失败 | |
| 时钟偏差容忍度 | 通过/失败 | |

## 推广计划

- [ ] 阶段1：IT 团队试点（1周）
- [ ] 阶段2：工程部门（1周）
- [ ] 阶段3：所有组织单元
- [ ] 已发送用户通知
- [ ] 帮助台已完成培训
- [ ] 已配置认证失败监控

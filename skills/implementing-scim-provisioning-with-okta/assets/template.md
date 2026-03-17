# SCIM 自动化配置（Provisioning）实施检查清单

## 项目：_______________
## 日期：_______________
## 工程师：_______________

## 实施前准备

- [ ] Okta 租户已配置并具备管理员权限
- [ ] 应用 API 支持用户 CRUD 操作
- [ ] SCIM 端点已配置 TLS 证书
- [ ] 数据库 Schema 支持 SCIM 用户属性
- [ ] Bearer Token 已生成并安全存储

## SCIM 服务器配置

| 设置 | 值 |
|---------|-------|
| 基础 URL | `https://______/scim/v2` |
| 认证方式 | Bearer Token / OAuth 2.0 |
| SCIM 版本 | 2.0 |
| 唯一 ID 字段 | userName |

## 属性映射

| Okta 属性 | SCIM 属性 | 必填 | 备注 |
|---------------|----------------|----------|-------|
| login | userName | 是 | |
| firstName | name.givenName | 是 | |
| lastName | name.familyName | 是 | |
| email | emails[0].value | 是 | |
| department | enterprise:department | 否 | |
| title | title | 否 | |

## 端点测试结果

| 端点 | 方法 | 状态 | 备注 |
|----------|--------|--------|-------|
| /Users | POST | [ ] 通过 | 创建用户 |
| /Users | GET | [ ] 通过 | 列出/过滤用户 |
| /Users/{id} | GET | [ ] 通过 | 获取单个用户 |
| /Users/{id} | PUT | [ ] 通过 | 替换用户 |
| /Users/{id} | PATCH | [ ] 通过 | 部分更新 |
| /Users/{id} | DELETE | [ ] 通过 | 删除用户 |
| /Groups | POST | [ ] 通过 | 创建群组 |
| /Groups | GET | [ ] 通过 | 列出群组 |
| /Groups/{id} | PATCH | [ ] 通过 | 更新成员 |

## Okta 配置

- [ ] SCIM 应用集成已创建
- [ ] 配置选项卡已配置基础 URL 和 Token
- [ ] "To App" 配置已启用（创建、更新、停用）
- [ ] 属性映射已验证
- [ ] Group Push 已配置（如需要）
- [ ] 测试用户已分配并成功配置
- [ ] 测试用户已取消分配并成功撤销配置

## 验证

- [ ] Okta SCIM 验证测试套件已通过
- [ ] 错误响应返回正确的 SCIM 错误格式
- [ ] 分页功能（startIndex 和 count 参数）正常工作
- [ ] 按 userName eq 过滤功能正常
- [ ] 停用操作将 active 设为 false（软删除）
- [ ] PATCH 操作处理 add/replace/remove

## 生产就绪

- [ ] SCIM 端点使用生产 TLS 证书
- [ ] Bearer Token 已从开发值轮换
- [ ] SCIM 端点已配置速率限制
- [ ] 配置失败的监控和告警已建立
- [ ] 配置错误处理和重试逻辑已测试
- [ ] 文档已更新 SCIM 集成详情

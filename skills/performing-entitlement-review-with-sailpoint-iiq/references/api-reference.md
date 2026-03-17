# API 参考：使用 SailPoint IdentityIQ 进行权限审查

## SailPoint IdentityIQ REST API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/identityiq/scim/v2/Users` | GET | 列出带权限和角色的身份 |
| `/identityiq/scim/v2/Users/{id}` | GET | 获取包含账户和权限的身份详情 |
| `/identityiq/scim/v2/Certifications` | GET | 列出支持过滤的认证活动 |
| `/identityiq/scim/v2/Certifications/{id}/items` | GET | 获取活动的认证项目 |
| `/identityiq/rest/certifications/{id}/statistics` | GET | 获取活动完成统计信息 |
| `/identityiq/rest/identities/{id}/policyViolations` | GET | 检查身份的 SoD 策略违规 |
| `/identityiq/rest/certifications/{id}/items/{itemId}` | POST | 提交认证项目的批准/撤销决策 |

## 认证

SailPoint IIQ REST API 使用 HTTP 基本认证。所有请求需要 `Content-Type: application/json`。

```
Authorization: Basic base64(username:password)
```

## 关键参数

| 参数 | 类型 | 使用位置 | 描述 |
|-----------|------|---------|-------------|
| `filter` | string | GET /Certifications | SCIM 过滤表达式（例如：`phase eq "Active"`） |
| `attributes` | string | GET /Users/{id} | 逗号分隔的要包含的属性 |
| `decision` | string | POST /items/{id} | 认证决策：`Approve`、`Revoke`、`Mitigate` |
| `comments` | string | POST /items/{id} | 审查员评论（用于审计跟踪） |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | SailPoint REST API 调用的 HTTP 客户端 |

## 参考资料

- SailPoint IdentityIQ REST API 指南: https://documentation.sailpoint.com/identityiq/
- SailPoint SCIM 2.0 API: https://documentation.sailpoint.com/identityiq/help/scimrest/
- SailPoint 认证 API: https://community.sailpoint.com/
- SoD 策略配置: https://documentation.sailpoint.com/identityiq/help/policies/

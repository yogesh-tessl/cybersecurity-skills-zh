# API 参考：SaaS 应用零信任

## Microsoft Graph API v1.0

### 认证
```python
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
Body: grant_type=client_credentials&client_id=X&client_secret=Y&scope=https://graph.microsoft.com/.default
```

### 条件访问
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/identity/conditionalAccess/policies` | 列出 CA 策略 |
| GET | `/identity/conditionalAccess/policies/{id}` | 获取策略详情 |

### 企业应用
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/servicePrincipals` | 列出服务主体 |
| GET | `/oauth2PermissionGrants` | 列出 OAuth 授权 |
| GET | `/appRoleAssignments` | 列出应用角色分配 |

### 身份保护
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/identityProtection/riskyUsers` | 列出高风险用户 |
| GET | `/identityProtection/riskDetections` | 风险检测事件 |

### CA 策略授权控制
| 控制项 | 描述 |
|--------|------|
| `mfa` | 要求多因素认证 |
| `compliantDevice` | 要求 Intune 合规设备 |
| `domainJoinedDevice` | 要求混合 Azure AD 加入 |
| `passwordChange` | 强制修改密码 |

### 高风险 OAuth 权限范围
| 权限范围 | 风险说明 |
|----------|----------|
| `Mail.ReadWrite` | 完整邮箱访问权限 |
| `Files.ReadWrite.All` | 所有 OneDrive/SharePoint 文件 |
| `Directory.ReadWrite.All` | 完整目录修改权限 |

## 参考资料
- Graph API：https://learn.microsoft.com/en-us/graph/api/overview
- 条件访问：https://learn.microsoft.com/en-us/entra/identity/conditional-access/

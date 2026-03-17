# API 参考：CyberArk 零常设权限

## CyberArk PVWA REST API v2

### 认证
```python
POST /api/auth/CyberArk/Logon
请求体: {"username": "admin", "password": "pass"}
返回: 会话令牌字符串
```

### 关键端点
| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/api/Safes` | 列出所有保险箱 |
| GET | `/api/Safes/{name}/Members` | 列出保险箱成员和权限 |
| GET | `/api/Platforms` | 列出已配置的平台 |
| GET | `/api/Accounts` | 列出特权账户 |
| GET | `/api/LiveSessions` | 列出活跃特权会话 |
| POST | `/api/Accounts/{id}/CheckIn` | 释放独占账户访问 |

### 保险箱成员权限
| 权限 | ZSP 含义 |
|------------|----------------|
| `useAccounts` | 可以发起特权会话 |
| `retrieveAccounts` | 可以检索密码 |
| `listAccounts` | 可以查看账户清单 |
| `requestsAuthorizationLevel1` | 需要双重控制审批 |

### 会话属性
| 字段 | 描述 |
|-------|-------------|
| `User` | 会话发起人 |
| `AccountName` | 目标特权账户 |
| `Duration` | 会话时长（秒） |
| `RemoteMachine` | 目标主机 |

## TEA 框架
| 组件 | API 字段 | 用途 |
|-----------|-----------|---------|
| 时间 | `MaxSessionDuration` | 超时后自动撤销 |
| 权限 | `AllowedPermissions` | 每次会话的范围访问 |
| 审批 | `requestsAuthorizationLevel` | 需要审批工作流 |

## 参考资料
- CyberArk REST API: https://docs.cyberark.com/pam-self-hosted/latest/en/Content/SDK/CyberArk%20REST%20API.htm
- CyberArk Secure Cloud Access: https://docs.cyberark.com/secure-cloud-access/

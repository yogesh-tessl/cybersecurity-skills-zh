# API 参考：Zscaler Private Access（ZPA）

## ZPA 管理 API

### 认证
```
POST https://config.private.zscaler.com/signin
Body: client_id=X&client_secret=Y
Returns: {"access_token": "...", "token_type": "Bearer"}
```

### 应用分段
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/mgmtconfig/v1/admin/customers/{id}/application` | 列出应用分段 |
| POST | `/mgmtconfig/v1/admin/customers/{id}/application` | 创建应用分段 |

### 服务组
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/mgmtconfig/v1/admin/customers/{id}/serverGroup` | 列出服务组 |

### 访问策略
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/mgmtconfig/v1/admin/customers/{id}/policySet/rules` | 列出策略规则 |

### 连接器
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/mgmtconfig/v1/admin/customers/{id}/connector` | 列出连接器 |

### 应用分段字段
| 字段 | 描述 |
|------|------|
| `name` | 应用分段名称 |
| `enabled` | 分段是否激活 |
| `bypassType` | `NEVER`、`ALWAYS` 或 `ON_NET` |
| `domainNames` | 分段的 FQDN 列表 |
| `tcpPortRanges` | 允许的 TCP 端口范围 |

### 绕过类型
| 值 | 安全影响 |
|----|---------|
| `NEVER` | 始终强制执行 ZPA（推荐） |
| `ALWAYS` | 完全绕过 ZPA（高风险） |
| `ON_NET` | 在企业网络内时绕过 |

## 参考资料
- ZPA API：https://help.zscaler.com/zpa/about-zpa-api
- ZPA 管理指南：https://help.zscaler.com/zpa

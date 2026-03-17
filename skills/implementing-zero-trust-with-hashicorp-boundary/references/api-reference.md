# API 参考：HashiCorp Boundary

## Boundary CLI（JSON 输出）

### 核心命令
```bash
boundary scopes list -scope-id=global -format=json
boundary targets list -scope-id=<id> -format=json
boundary host-catalogs list -scope-id=<id> -format=json
boundary credential-stores list -scope-id=<id> -format=json
boundary sessions list -scope-id=<id> -format=json
boundary auth-methods list -scope-id=global -format=json
```

### 环境变量
| 变量 | 描述 |
|------|------|
| `BOUNDARY_ADDR` | 控制器地址（如 `http://127.0.0.1:9200`）|
| `BOUNDARY_TOKEN` | 认证令牌 |

### 访问目标字段
| 字段 | 描述 |
|------|------|
| `name` | 目标显示名称 |
| `type` | `tcp` 或 `ssh` |
| `session_max_seconds` | 最大会话时长 |
| `session_connection_limit` | 最大并发连接数（-1 表示不限）|

### 凭据存储类型
| 类型 | 描述 |
|------|------|
| `vault` | Vault 代理的动态凭据（推荐）|
| `static` | 存储在 Boundary 中的静态凭据 |

### 认证方法类型
| 类型 | 零信任适用性 |
|------|------------|
| `oidc` | 推荐（支持 SSO、MFA）|
| `ldap` | 配合 MFA 可接受 |
| `password` | 不建议用于零信任 |

### 会话录制
```bash
boundary targets update tcp -id=<id> -enable-session-recording=true \
  -storage-bucket-id=<bucket-id>
```

## 参考资料
- Boundary 文档：https://developer.hashicorp.com/boundary/docs
- Boundary CLI：https://developer.hashicorp.com/boundary/docs/commands
- Boundary API：https://developer.hashicorp.com/boundary/api-docs

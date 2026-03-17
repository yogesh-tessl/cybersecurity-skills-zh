# API 参考：实施 HashiCorp Vault 动态密钥

## 依赖库

### hvac（HashiCorp Vault 客户端）
- **安装**：`pip install hvac`
- **文档**：https://hvac.readthedocs.io/en/stable/

## 数据库密钥引擎

| 方法 | 描述 |
|--------|-------------|
| `secrets.database.configure()` | 设置数据库连接 |
| `secrets.database.create_role()` | 定义动态凭据角色 |
| `secrets.database.generate_credentials()` | 生成短暂数据库凭据 |
| `secrets.database.rotate_root_credentials()` | 轮换数据库根密码 |
| 插件：`postgresql-database-plugin`、`mysql-database-plugin`、`mongodb-database-plugin` |

## AWS 密钥引擎

| 方法 | 描述 |
|--------|-------------|
| `secrets.aws.configure_root_iam_credentials()` | 设置 AWS 根凭据 |
| `secrets.aws.create_or_update_role()` | 定义 IAM 角色模板 |
| `secrets.aws.generate_credentials()` | 生成动态 IAM 密钥 |
| 凭据类型：`iam_user`、`assumed_role`、`federation_token` |

## PKI 密钥引擎

| 方法 | 描述 |
|--------|-------------|
| `sys.enable_secrets_engine(backend_type="pki")` | 启用 PKI |
| `secrets.pki.generate_root()` | 创建 CA 根证书 |
| `secrets.pki.create_or_update_role()` | 定义证书颁发角色 |
| `secrets.pki.generate_certificate()` | 颁发动态证书 |

## 租约管理

| 方法 | 描述 |
|--------|-------------|
| `sys.list_leases(prefix)` | 列出活跃租约 |
| `sys.revoke_lease(lease_id)` | 撤销特定凭据 |
| `sys.revoke_prefix(prefix)` | 撤销前缀下的所有租约 |
| `sys.renew_lease(lease_id, increment)` | 延长租约 TTL |

## 认证方法

| 方法 | 描述 |
|--------|-------------|
| `auth.token` | 基于令牌的认证 |
| `auth.approle.login()` | 应用程序的 AppRole |
| `auth.kubernetes.login()` | Kubernetes 服务账户 |
| `auth.aws.iam_login()` | 基于 AWS IAM 的认证 |

## 系统操作

| 方法 | 描述 |
|--------|-------------|
| `sys.read_health_status()` | Vault 健康检查 |
| `sys.list_mounted_secrets_engines()` | 列出密钥引擎 |
| `sys.list_auth_methods()` | 列出认证后端 |
| `sys.enable_audit_device()` | 启用审计日志记录 |

## 外部参考
- Vault 文档：https://developer.hashicorp.com/vault/docs
- hvac Python 客户端：https://hvac.readthedocs.io/
- 数据库密钥：https://developer.hashicorp.com/vault/docs/secrets/databases
- AWS 密钥：https://developer.hashicorp.com/vault/docs/secrets/aws
- PKI 密钥：https://developer.hashicorp.com/vault/docs/secrets/pki

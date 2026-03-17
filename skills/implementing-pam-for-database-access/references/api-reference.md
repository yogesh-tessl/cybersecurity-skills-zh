# API 参考：为数据库访问实施 PAM

## HashiCorp Vault 数据库密钥引擎

```bash
# 启用数据库密钥引擎
vault secrets enable database

# 配置 PostgreSQL 连接
vault write database/config/postgresql \
  plugin_name=postgresql-database-plugin \
  connection_url="postgresql://{{username}}:{{password}}@db.example.com:5432/mydb" \
  allowed_roles="readonly,readwrite" \
  username="vault_admin" password="admin_pass"

# 创建动态凭据角色
vault write database/roles/readonly \
  db_name=postgresql \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";" \
  default_ttl="1h" max_ttl="24h"

# 生成动态凭据
vault read database/creds/readonly
```

## hvac Python 客户端

```python
import hvac
client = hvac.Client(url='http://127.0.0.1:8200', token='s.xxx')
creds = client.secrets.database.generate_credentials('readonly')
# creds['data']['username'], creds['data']['password']
```

## CyberArk Privileged Cloud API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/Accounts?search=database` | GET | 列出数据库账户 |
| `/api/Accounts/{id}/Password/Retrieve` | POST | 检出密码 |
| `/api/Accounts/{id}/CheckIn` | POST | 归还密码 |
| `/api/LiveSessions` | GET | 列出活跃 PSM 会话 |
| `/api/Recordings` | GET | 列出会话录制 |

## 特权数据库角色

| 数据库 | 特权角色 | 风险 |
|----------|-----------------|------|
| PostgreSQL | pg_read_all_data, rds_superuser | 关键 |
| MySQL | SUPER, ALL PRIVILEGES, GRANT OPTION | 关键 |
| Oracle | DBA, SYSDBA, SYSOPER | 关键 |
| SQL Server | sysadmin, db_owner, securityadmin | 关键 |

## 会话代理配置

| 代理 | 协议 | 功能 |
|-------|----------|---------|
| CyberArk PSM | RDP/SSH | 完整会话录制 + 键盘记录 |
| Teleport | PostgreSQL/MySQL 协议 | 查询审计日志 |
| StrongDM | 所有主流数据库 | 即时访问 + 审批工作流 |

## NIST 800-53 PAM 控制

| 控制项 | 描述 |
|---------|-------------|
| AC-2(4) | 账户操作的自动审计 |
| AC-6(1) | 授权访问安全功能 |
| AC-6(2) | 非安全功能使用非特权访问 |
| AC-6(5) | 特权账户仅用于特权功能 |
| AU-9 | 审计信息保护 |

### 参考资料

- Vault 数据库密钥：https://developer.hashicorp.com/vault/docs/secrets/databases
- CyberArk REST API：https://docs.cyberark.com/Product-Doc/OnlineHelp/PAS/Latest/en/Content/WebServices/Implementing%20Privileged%20Account%20Security%20Web%20Services%20SDK.htm
- NIST SP 800-53 AC-6：https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/

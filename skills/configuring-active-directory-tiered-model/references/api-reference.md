# Active Directory 分层模型 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| ldap3 | `pip install ldap3` | LDAP 查询，用于 AD 组和账户枚举 |
| pyad | `pip install pyad` | Windows AD 对象操作 |

## 关键 ldap3 方法

| 方法 | 描述 |
|--------|-------------|
| `Connection(server, user, password, authentication=NTLM)` | NTLM 认证的 LDAP 绑定 |
| `conn.search(base_dn, filter, attributes)` | 搜索 AD 对象 |
| `conn.entries` | 搜索的结果条目 |

## AD 层级定义（Microsoft ESAE）

| 层级 | 资产 | 管理账户 |
|------|--------|----------------|
| Tier 0 | 域控制器、AD、PKI、ADFS | Domain Admins、Enterprise Admins |
| Tier 1 | 成员服务器、应用程序 | 服务器管理员、应用管理员 |
| Tier 2 | 工作站、终端用户 | 帮助台、工作站管理员 |

## 关键 AD 组（Tier 0）

| 组 | SID 后缀 |
|-------|-----------|
| Domain Admins | -512 |
| Enterprise Admins | -519 |
| Schema Admins | -518 |
| Administrators | -544 |
| Account Operators | -548 |
| Backup Operators | -551 |

## UserAccountControl 标志

| 标志 | 值 | 描述 |
|------|-------|-------------|
| ACCOUNTDISABLE | 0x2 | 账户已禁用 |
| DONT_EXPIRE_PASSWORD | 0x10000 | 密码永不过期 |
| NOT_DELEGATED | 0x100000 | 账户对委托敏感 |

## 外部参考

- [Microsoft ESAE 架构](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)
- [ldap3 文档](https://ldap3.readthedocs.io/)
- [AD 安全最佳实践](https://adsecurity.org/)

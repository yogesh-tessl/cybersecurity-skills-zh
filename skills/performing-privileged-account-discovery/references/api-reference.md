# 特权账户发现 — API 参考

## ldap3 库

用于查询 Active Directory 的 Python LDAP 客户端。

### 连接设置
```python
from ldap3 import Server, Connection, ALL, SUBTREE
server = Server("ldaps://dc.example.com", get_info=ALL, use_ssl=True)
conn = Connection(server, user="DOMAIN\user", password="pass", auto_bind=True)
```

### 关键搜索过滤器

| 用途 | LDAP 过滤器 |
|------|-------------|
| 特权组 | `(&(objectClass=group)(cn=Domain Admins))` |
| 嵌套成员 | `(memberOf:1.2.840.113556.1.4.1941:=<group_dn>)` |
| 服务账户 | `(&(objectClass=user)(servicePrincipalName=*))` |
| AdminCount 标志 | `(&(objectClass=user)(adminCount=1))` |
| 禁用账户 | `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))` |

### LDAP 匹配规则（OID）

- `1.2.840.113556.1.4.1941` — `LDAP_MATCHING_RULE_IN_CHAIN`（递归组成员）
- `1.2.840.113556.1.4.803` — `LDAP_MATCHING_RULE_BIT_AND`（UAC 标志按位与）

### UserAccountControl 标志

| 标志 | 十六进制 | 描述 |
|------|---------|------|
| ACCOUNTDISABLE | 0x0002 | 账户已禁用 |
| PASSWD_NOTREQD | 0x0020 | 不需要密码 |
| DONT_EXPIRE_PASSWORD | 0x10000 | 密码永不过期 |
| NOT_DELEGATED | 0x100000 | 账户对委派敏感 |

## 默认特权组

Domain Admins、Enterprise Admins、Schema Admins、Administrators、Account Operators、Backup Operators、Server Operators、Print Operators、DnsAdmins。

## 输出结构

```json
{
  "report": "privileged_account_discovery",
  "domain": "DC=example,DC=com",
  "privileged_groups": [{"group": "Domain Admins", "member_count": 5, "members": []}],
  "service_accounts": [{"username": "svc_sql", "spns": ["MSSQLSvc/db01:1433"]}],
  "admin_count_users": ["oldadmin", "testuser"]
}
```

## CLI 用法

```bash
python agent.py --server ldaps://dc.example.com --username "DOMAIN\analyst" --password "pass" --output report.json
```

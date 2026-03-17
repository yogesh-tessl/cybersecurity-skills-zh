# API 参考：Active Directory 攻击模拟 Agent

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| impacket | >=0.11.0 | Kerberos 攻击、SMB 交互、DCSync |
| ldap3 | >=2.9 | 用户、组、SPN 的 LDAP 枚举 |

## CLI 用法

```bash
python scripts/agent.py \
  --dc-ip 10.10.10.1 \
  --domain corp.local \
  --username testuser \
  --password 'P@ssw0rd' \
  --output ad_report.json
```

## 函数

### `ldap_enum_users(dc_ip, domain, username, password) -> list`
通过 LDAP 枚举所有域用户对象。返回包含 `samaccountname`、`spns`、`no_preauth`、`admin_count` 的字典列表。

### `find_kerberoastable(users) -> list`
过滤设置了 `servicePrincipalName` 的账户（Kerberoasting 目标，通过 `impacket-GetUserSPNs` 攻击）。

### `find_asrep_roastable(users) -> list`
过滤设置了 UAC 标志 `DONT_REQUIRE_PREAUTH`（0x400000）的账户。

### `enum_groups(dc_ip, domain, username, password) -> dict`
通过 LDAP 查询 Domain Admins、Enterprise Admins、Schema Admins、Backup Operators、Account Operators 的成员关系。

### `check_smb_signing(target_ip) -> bool`
连接到 445 端口的 SMB 并检查是否需要签名。当中继攻击可行时返回 `False`。

### `generate_report(users, groups, dc_ip) -> dict`
将发现汇总为包含风险摘要的 JSON 报告。

## 输出结构

```json
{
  "assessment_date": "ISO-8601",
  "total_users": 500,
  "kerberoastable_accounts": ["svc-sql", "svc-web"],
  "asrep_roastable_accounts": ["old-account"],
  "high_value_groups": {"Domain Admins": 5},
  "dc_smb_signing_required": true,
  "risk_summary": ["CRITICAL: 2 accounts are Kerberoastable"]
}
```

## 关键 Impacket 模块

- `impacket.krb5.kerberosv5`：TGT/TGS 请求函数
- `impacket.smbconnection.SMBConnection`：SMB 协商与签名检查
- `impacket.dcerpc.v5.samr`：SAM 远程协议，用于用户/组枚举
- `ldap3.Connection.search()`：带过滤器和属性列表的 LDAP 搜索

# API 参考：执行 Active Directory 林信任攻击

## 使用的库
- **impacket**：通过 `lsat.hLsarLookupSids2()` 进行 SMB/RPC 传输和 LSA SID 查找
- **ldap3**：针对 `trustedDomain` 对象和 `foreignSecurityPrincipal` 容器的 LDAP 查询
- **json**：审计报告的 JSON 序列化

## CLI 接口
```
python agent.py --dc 10.0.0.1 --domain corp.local --username admin --password Pass123 trusts
python agent.py --dc 10.0.0.1 --domain corp.local --username admin --password Pass123 foreign
python agent.py --dc 10.0.0.1 --domain corp.local --username admin --password Pass123 lookup-sid --sid S-1-5-21-...
python agent.py --dc 10.0.0.1 --domain corp.local --username admin --password Pass123 full
```

## 核心函数

### `enumerate_trusts_ldap(dc_host, domain, username, password)` — 信任关系枚举
LDAP 搜索：`(objectClass=trustedDomain)`，在 `CN=System,DC=...` 下。
属性：trustPartner、trustDirection、trustType、trustAttributes、flatName。
解码信任属性位掩码，包括 SID 过滤、林传递性、RC4 加密。

### `enumerate_foreign_principals(dc_host, domain, username, password)` — 跨林成员
LDAP 搜索：`(objectClass=foreignSecurityPrincipal)`，在 `CN=ForeignSecurityPrincipals` 下。
过滤常见 SID（S-1-5-x 含 3 个连字符）。返回组成员关系。

### `lookup_sid_cross_forest(dc_host, domain, username, password, target_sid)` — LSA SID 解析
打开 SMB 传输到 `\lsarpc`，绑定 MSRPC_UUID_LSAT，调用 `hLsarLookupSids2()`。
跨信任边界解析 SID。

### `assess_trust_risk(trusts, foreign_principals)` — 风险评分
评分规则：+40 SID 过滤已禁用，+20 RC4 加密，+15 双向信任，+10 林传递。

### `full_audit(dc_host, domain, username, password)` — 综合审计

## 信任方向值
| 值 | 方向 |
|----|------|
| 0 | 已禁用 |
| 1 | 入站 |
| 2 | 出站 |
| 3 | 双向 |

## 信任属性标志
| 标志 | Hex | 描述 |
|------|-----|------|
| NON_TRANSITIVE | 0x01 | 信任不可传递 |
| QUARANTINED_DOMAIN | 0x04 | SID 过滤已启用 |
| FOREST_TRANSITIVE | 0x08 | 全林可传递信任 |
| USES_RC4_ENCRYPTION | 0x80 | RC4 信任密钥（弱于 AES） |

## Impacket RPC 调用
| 调用 | 模块 | 用途 |
|------|------|------|
| `hLsarOpenPolicy2` | lsad | 打开 LSA 策略句柄 |
| `hLsarLookupSids2` | lsat | 跨信任解析 SID 为名称 |
| SMBTransport(`\lsarpc`) | transport | SMB 上的 RPC 传输 |

## 依赖项
- `impacket` >= 0.11.0
- `ldap3` >= 2.9.0
- 需要访问 DC 端口 389（LDAP）、445（SMB）、88（Kerberos）

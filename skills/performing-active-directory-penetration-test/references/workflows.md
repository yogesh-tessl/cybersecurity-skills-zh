# 工作流程 — Active Directory 渗透测试（Penetration Testing）

## AD 攻击流程

```
域用户凭据
    │
    ├── 枚举
    │   ├── BloodHound（攻击路径）
    │   ├── LDAP 查询（用户、群组、GPO）
    │   └── 服务账户发现（SPN）
    │
    ├── Kerberos 攻击
    │   ├── Kerberoasting → 哈希破解
    │   ├── AS-REP Roasting → 哈希破解
    │   └── 委派滥用（无约束/约束/RBCD）
    │
    ├── ADCS 攻击
    │   ├── ESC1-ESC8 证书模板利用
    │   └── 基于证书的域管理员认证
    │
    ├── 凭据收集（Credential Harvesting）
    │   ├── LSASS 转储（Mimikatz）
    │   ├── SAM/SYSTEM 提取
    │   └── DPAPI 凭据解密
    │
    ├── 域权限提升
    │   ├── DCSync（krbtgt + 所有哈希）
    │   ├── 黄金票据（Golden Ticket）
    │   └── AdminSDHolder 持久化（Persistence）
    │
    └── 影响演示
        ├── 完整域哈希提取
        ├── 访问敏感资源
        └── 跨森林信任滥用
```

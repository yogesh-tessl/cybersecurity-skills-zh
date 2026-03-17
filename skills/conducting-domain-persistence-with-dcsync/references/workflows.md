# 工作流程 - DCSync 域持久化（Domain Persistence）

## DCSync 攻击链

```
1. 前置条件
   ├── 域管理员账户或具有复制权限的账户
   ├── 对域控制器的网络访问（TCP/135、动态 RPC）
   └── 工具：Mimikatz（Windows）或 secretsdump.py（Linux）

2. 凭据提取（Credential Extraction）
   ├── 提取 KRBTGT 哈希（黄金票据（Golden Ticket）能力）
   ├── 提取 Administrator 哈希（立即获得域管理员访问）
   ├── 提取所有域哈希（全量转储）
   └── 提取服务账户哈希（横向移动）

3. 黄金票据（Golden Ticket）持久化
   ├── 使用 KRBTGT 哈希伪造黄金票据
   ├── 设置任意用户、SID 和组成员关系
   ├── 将票据导入当前会话
   └── 访问域中的任意资源

4. DCSync 权限持久化
   ├── 在 AD 中创建低调账户
   ├── 授予 DS-Replication-Get-Changes-All 权限
   ├── 使用 ACL 枚举验证权限
   └── 该账户现在可独立执行 DCSync
```

## 黄金票据（Golden Ticket）生命周期

```
创建：KRBTGT 哈希 + 域 SID → 黄金票据（10 年有效期）
使用：导入票据 → 访问域中任意服务
存活：即使重置密码也能持续（双重 KRBTGT 重置除外）
检测：异常的 TGT 生存期、不存在的用户、不可能的 SID
清理：双重 KRBTGT 密码重置（两次重置间隔 10 小时以上）
```

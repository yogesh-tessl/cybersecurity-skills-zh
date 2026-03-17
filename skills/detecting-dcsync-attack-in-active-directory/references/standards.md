# 标准与参考 - Active Directory 中的 DCSync 攻击检测

## MITRE ATT&CK 凭据访问（TA0006）

| 技术 | 名称 | 关联性 |
|-----------|------|-----------|
| T1003.006 | OS 凭据转储：DCSync | 主要技术 |
| T1003.001 | LSASS 内存 | 常与 DCSync 结合以实现完整凭据窃取 |
| T1003.003 | NTDS | 使用 ntdsutil 或卷影副本的 DCSync 替代方案 |
| T1078.002 | 合法账户：域账户 | 使用转储的凭据 |
| T1558.001 | 窃取或伪造 Kerberos 票据：黄金票据 | KRBTGT 哈希提取的主要目标 |
| T1222.001 | 文件和目录权限修改 | 授予复制权限 |

## 关键复制 GUID

| GUID | 权限名称 | 风险 |
|------|----------------|------|
| 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 | DS-Replication-Get-Changes | DCSync 必需 |
| 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 | DS-Replication-Get-Changes-All | 包含机密属性（密码） |
| 89e95b76-444d-4c62-991a-0facbeda640c | DS-Replication-Get-Changes-In-Filtered-Set | 部分复制权限 |

## DCSync 检测的 Windows Event ID

| Event ID | 来源 | 描述 |
|----------|--------|-------------|
| 4662 | Security | 目录服务对象访问（主要检测） |
| 4624 | Security | 成功登录（关联复制来源） |
| 4672 | Security | 分配特殊权限（管理员登录） |
| 4738 | Security | 用户账户变更（权限授予） |
| 5136 | Security | 目录服务对象修改（ACL 变更） |

## 使用 DCSync 的已知威胁行为者

| 行为者 | 背景 |
|-------|---------|
| APT29（Cozy Bear） | 在 SolarWinds 攻击活动中使用 DCSync |
| FIN6 | 在零售/酒店业进行凭据收割的 DCSync |
| Wizard Spider | TrickBot/Conti 勒索软件在加密前使用 DCSync |
| APT28（Fancy Bear） | 在政府网络入侵中使用 DCSync |
| LAPSUS$ | AD 攻陷后使用 DCSync 进行数据盗窃 |

## 合法复制来源

| 来源 | 原因 | 区分方式 |
|--------|--------|--------------------|
| 域控制器 | 正常 AD 复制 | 计算机账户以 $ 结尾 |
| Azure AD Connect | 混合身份同步 | MSOL_ 服务账户 |
| 备份软件 | AD 备份操作 | 已记录的服务账户 |
| 迁移工具 | 跨林迁移 | 临时的、已记录的操作 |

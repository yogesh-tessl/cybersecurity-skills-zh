# BloodHound 分析报告模板

## 项目详情

| 字段 | 值 |
|---|---|
| 项目 ID | [ID] |
| 域 | [domain.local] |
| 采集日期 | YYYY-MM-DD |
| 采集工具 | SharpHound v2.x |
| 分析师 | [姓名] |

## 域统计信息

| 指标 | 数量 |
|---|---|
| 用户数 | XXX |
| 启用用户数 | XXX |
| 计算机数 | XXX |
| 群组数 | XXX |
| 域管理员数 | XX |
| OU 数 | XX |
| GPO 数 | XX |
| 信任关系数 | XX |

## 高风险发现摘要

| # | 发现 | 严重级别 | 数量 | MITRE |
|---|---|---|---|---|
| 1 | Kerberoastable 账户 | 严重 | XX | T1558.003 |
| 2 | 非域控的无约束委派 | 严重 | XX | T1558.001 |
| 3 | AS-REP Roastable 账户 | 高 | XX | T1558.004 |
| 4 | 约束委派滥用 | 高 | XX | T1550.003 |
| 5 | 过度 ACL 权限 | 高 | XX | T1484 |
| 6 | 域用户 = 本地管理员 | 高 | XX | T1078.002 |
| 7 | 陈旧管理员会话 | 中 | XX | T1550.002 |

## 已识别攻击路径

### 路径 1：Kerberoasting 到域管理员

```
[已控账户]
  -> Kerberoast SVC_SQL@CORP.LOCAL (T1558.003)
  -> 离线破解哈希 (hashcat -m 13100)
  -> SVC_SQL AdminTo SQL01 (T1078.002)
  -> SQL01 HasSession DA_ADMIN (T1033)
  -> 在 SQL01 上转储 LSASS (T1003.001)
  -> 获得域管理员
```

**可行性：** 高 - 服务账户使用弱密码
**检测风险：** 低 - Kerberoasting 默认产生极少日志

### 路径 2：ACL 滥用链

```
[已控账户]
  -> GenericAll on HELPDESK_ADMIN (T1484)
  -> ForceChangePassword on HELPDESK_ADMIN
  -> HELPDESK_ADMIN MemberOf IT_ADMINS
  -> IT_ADMINS AdminTo DC01
  -> 获得域管理员
```

**可行性：** 中 - 需要与目标账户交互
**检测风险：** 中 - 密码重置产生事件 ID 4724

### 路径 3：委派滥用

```
[已控账户]
  -> AdminTo WEB01（无约束委派）
  -> 在 WEB01 部署 Rubeus 监控
  -> 通过 PetitPotam 强制 DC01 认证 (T1187)
  -> 捕获 DC01$ TGT
  -> 将票据传递至 DC01 (T1550.003)
  -> DCSync (T1003.006)
  -> 获得域管理员
```

**可行性：** 高 - 非 DC 上存在无约束委派
**检测风险：** 高 - PetitPotam 强制认证可能触发告警

## Kerberoastable 账户

| 账户 | SPN | 是否特权 | 密码使用期 | 风险 |
|---|---|---|---|---|
| SVC_SQL@CORP.LOCAL | MSSQLSvc/SQL01:1433 | 是（AdminCount） | 365 天 | 严重 |
| SVC_WEB@CORP.LOCAL | HTTP/WEB01 | 否 | 180 天 | 高 |
| SVC_BACKUP@CORP.LOCAL | HOST/BACKUP01 | 是（备份操作员） | 730 天 | 严重 |

## 无约束委派

| 计算机 | 操作系统 | 是否域控 | 风险 |
|---|---|---|---|
| WEB01.CORP.LOCAL | Server 2019 | 否 | 严重 |
| PRINT01.CORP.LOCAL | Server 2016 | 否 | 严重 |

## ACL 错误配置

| 来源 | 边类型 | 目标 | 风险 |
|---|---|---|---|
| HELPDESK@CORP.LOCAL | GenericAll | IT_ADMINS@CORP.LOCAL | 高 |
| SVC_DEPLOY@CORP.LOCAL | WriteDACL | SERVER_ADMINS@CORP.LOCAL | 高 |
| HR_USERS@CORP.LOCAL | AddMember | VPN_USERS@CORP.LOCAL | 中 |

## 修复优先级

### 立即（0-7 天）
1. 移除 WEB01、PRINT01 的无约束委派
2. 重置 Kerberoastable 特权账户密码（25 位以上）
3. 移除 HELPDESK 对 IT_ADMINS 的 GenericAll 权限

### 短期（7-30 天）
1. 将服务账户迁移至组托管服务账户（gMSA）
2. 为服务账户启用仅 AES Kerberos 加密
3. 将特权账户加入 Protected Users 群组
4. 实施本地管理员密码方案（LAPS）

### 长期（30-90 天）
1. 实施 Active Directory 分层模型
2. 部署特权访问工作站（PAW）
3. 为 Kerberos 事件启用高级审计策略
4. 定期开展 BloodHound 评估（每季度）

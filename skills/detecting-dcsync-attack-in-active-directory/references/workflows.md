# 详细狩猎工作流程 - DCSync 攻击检测

## 阶段 1：枚举合法复制账户

### 步骤 1.1 - 列出所有域控制器（DC）
```powershell
Get-ADDomainController -Filter * | Select-Object Name, IPv4Address, OperatingSystem
```

### 步骤 1.2 - 查找具有复制权限的账户
```powershell
# 查找所有拥有"复制目录更改"权限的账户
Import-Module ActiveDirectory
$rootDSE = Get-ADRootDSE
$domainDN = $rootDSE.defaultNamingContext
$acl = Get-Acl "AD:\$domainDN"
$acl.Access | Where-Object {
    $_.ObjectType -eq "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" -or
    $_.ObjectType -eq "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
} | Select-Object IdentityReference, ActiveDirectoryRights, ObjectType
```

### 步骤 1.3 - BloodHound 查询 DCSync 权限
```cypher
MATCH p=(n)-[:GetChanges|GetChangesAll]->(d:Domain)
WHERE NOT n:Domain
RETURN n.name, labels(n)
```

## 阶段 2：部署检测

### 步骤 2.1 - 启用所需审计策略
```cmd
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable
```

### 步骤 2.2 - 在域对象上配置 SACL（系统访问控制列表）
对域根对象应用 SACL，监控以下内容：
- 控制访问权限
- 对复制 GUID 的访问
- 来自 Everyone 或 Authenticated Users 的操作

## 阶段 3：主动监控

### 步骤 3.1 - Splunk 实时检测
```spl
index=wineventlog source="WinEventLog:Security" EventCode=4662
| rex field=Properties "(?<guid>\{[0-9a-f-]+\})"
| where guid IN ("{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
    "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
    "{89e95b76-444d-4c62-991a-0facbeda640c}")
| lookup dc_accounts SubjectUserName OUTPUT is_dc
| where is_dc!="true"
| eval alert_severity="CRITICAL"
| table _time SubjectUserName SubjectDomainName Computer guid alert_severity
```

### 步骤 3.2 - 网络层检测
```spl
index=zeek sourcetype=dce_rpc
| where operation="DRSGetNCChanges"
| lookup domain_controllers src_ip OUTPUT is_dc
| where is_dc!="true"
| table _time src_ip dst_ip operation
```

## 阶段 4：调查取证

### 步骤 4.1 - 确定来源机器
将事件 4662 与事件 4624 关联，以识别来源工作站：
```spl
index=wineventlog EventCode=4624 LogonType=3
| where TargetUserName=[suspected_account]
| table _time TargetUserName IpAddress WorkstationName LogonType
```

### 步骤 4.2 - 检查后续凭据滥用
```spl
index=wineventlog EventCode=4769
| where ServiceName="krbtgt"
| where TicketEncryptionType="0x17"
| table _time TargetUserName ServiceName IpAddress TicketEncryptionType
```

## 阶段 5：响应处置

### 步骤 5.1 - 立即遏制
1. 立即禁用失陷账户
2. 重置 KRBTGT 密码（两次，间隔 12 小时）
3. 重置所有服务账户密码
4. 在网络层封锁来源 IP
5. 隔离来源机器进行取证分析

### 步骤 5.2 - 修复整改
1. 移除未授权的复制权限
2. 审查所有具有 DCSync 能力的账户权限
3. 实施分层管理（tiered administration）模型
4. 启用 Microsoft Defender for Identity 的 DCSync 告警
5. 为管理员账户部署 Protected Users 安全组

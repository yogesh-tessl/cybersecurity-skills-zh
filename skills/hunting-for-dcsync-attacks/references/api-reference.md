# DCSync 攻击检测参考

## Windows 事件 ID 4662

当 Active Directory 中的对象被访问时，记录目录服务访问事件。

### 所需组策略配置

```
计算机配置 > 策略 > Windows 设置 > 安全设置 >
高级审核策略配置 > 审核策略 > DS 访问 >
审核目录服务访问：成功、失败
```

### 所需 SACL 配置

在域根对象的 SACL 上添加"域计算机"，以检测机器账户的 DCSync 行为。

## 关键检测 GUID

| GUID | 权限 | 描述 |
|------|------|------|
| 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 | DS-Replication-Get-Changes | 读取复制变更 |
| 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 | DS-Replication-Get-Changes-All | 读取所有复制变更（含密钥） |
| 89e95b76-444d-4c62-991a-0facbeda640c | DS-Replication-Get-Changes-In-Filtered-Set | 过滤复制集 |

### AccessMask 值

`0x100`（十进制 256）= 控制访问——扩展权限验证通过后记录访问。

## Splunk 检测查询

```spl
index=wineventlog EventCode=4662
| where AccessMask="0x100"
| where match(Properties, "(?i)1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") OR match(Properties, "(?i)1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
| where NOT match(SubjectUserName, "\\$$")
| eval is_dc=if(match(SubjectUserName, "(?i)(DC|AZUREADCONNECT)"), "legitimate", "suspicious")
| where is_dc="suspicious"
| stats count by SubjectUserName, SubjectDomainName, Computer, Properties
```

## Elastic KQL 检测

```
event.code: "4662" AND winlog.event_data.AccessMask: "0x100" AND
winlog.event_data.Properties: (*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2* OR *1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*)
AND NOT winlog.event_data.SubjectUserName: *$
```

## PowerShell 检测

```powershell
# 查询事件 4662 中的复制 GUID 访问
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4662
} | Where-Object {
    $_.Properties[8].Value -match '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' -and
    $_.Properties[1].Value -notmatch '\$$'
} | Select-Object TimeCreated,
    @{N='Account';E={$_.Properties[1].Value}},
    @{N='Domain';E={$_.Properties[2].Value}}

# 列出具有复制权限的账户
Import-Module ActiveDirectory
(Get-Acl "AD:\DC=domain,DC=local").Access |
    Where-Object { $_.ObjectType -in @(
        '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
        '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    )} | Select-Object IdentityReference, ActiveDirectoryRights
```

## 攻击工具（用于检测签名）

```bash
# Mimikatz DCSync
lsadump::dcsync /domain:corp.local /user:krbtgt

# Impacket secretsdump.py
secretsdump.py -just-dc corp.local/admin:Password@dc01.corp.local

# Impacket - 指定用户
secretsdump.py -just-dc-user krbtgt corp.local/admin:Password@dc01.corp.local
```

## MITRE ATT&CK 映射

- **技术**：T1003.006 - OS 凭据转储：DCSync
- **战术**：凭据访问
- **平台**：Windows
- **数据源**：Active Directory：Active Directory 对象访问、网络流量

## 响应清单

1. 立即禁用失陷账户
2. 重置 krbtgt 密码两次（两次重置间隔 12 小时）
3. 吊销所有 Kerberos 票据（清除票据缓存）
4. 审计在域对象上具有复制权限的所有账户
5. 检查源主机是否存在其他失陷指标
6. 检查持久化机制（计划任务、服务、WMI）

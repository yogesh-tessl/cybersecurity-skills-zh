# API 参考：检测黄金票据攻击

## python-evtx 库
```python
from Evtx.Evtx import FileHeader
with open("Security.evtx", "rb") as f:
    fh = FileHeader(f)
    for record in fh.records():
        xml_string = record.xml()
```

## 关键事件 ID

### 事件 4768 - Kerberos TGT 请求（AS-REQ）
```xml
<Data Name="TargetUserName">admin_user</Data>
<Data Name="TargetDomainName">CORP.LOCAL</Data>
<Data Name="TicketEncryptionType">0x12</Data>
<Data Name="PreAuthType">15</Data>
<Data Name="IpAddress">::ffff:10.0.0.50</Data>
```

### 事件 4624 - 登录事件
```xml
<Data Name="TargetUserName">user</Data>
<Data Name="LogonType">3</Data>
<Data Name="AuthenticationPackageName">Kerberos</Data>
<Data Name="IpAddress">10.0.0.50</Data>
<Data Name="WorkstationName">WKS01</Data>
```

### 事件 4672 - 特殊权限分配
```xml
<Data Name="SubjectUserName">user</Data>
<Data Name="SubjectDomainName">CORP</Data>
<Data Name="PrivilegeList">SeDebugPrivilege SeTcbPrivilege</Data>
```

## 黄金票据检测指标
| 指标 | 证据 |
|-----------|----------|
| 孤立登录 | Kerberos 登录（4624）无对应 TGT 请求（4768） |
| 权限异常 | 非管理员账户获得管理员权限（4672） |
| 异常 TGT 生命周期 | TGT 有效期超过 10 小时（默认最大值） |
| RC4 TGT 占多数 | 超过 50% 的 TGT 使用 0x17 加密 |
| 域 SID 不匹配 | TGT 域 SID 与域控制器不同 |

## MITRE ATT&CK
- T1558.001 - 黄金票据（Golden Ticket）
- T1550 - 使用替代认证材料

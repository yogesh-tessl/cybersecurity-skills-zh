# API 参考：检测 Kerberoasting 攻击

## python-evtx 库
```python
from Evtx.Evtx import FileHeader
with open("Security.evtx", "rb") as f:
    fh = FileHeader(f)
    for record in fh.records():
        xml_string = record.xml()
```

## 事件 ID 4769 - Kerberos TGS 请求
```xml
<EventData>
  <Data Name="TargetUserName">svc_sql</Data>
  <Data Name="ServiceName">MSSQLSvc/db01.corp.local:1433</Data>
  <Data Name="TicketEncryptionType">0x17</Data>
  <Data Name="TicketOptions">0x40810000</Data>
  <Data Name="IpAddress">::ffff:10.0.0.50</Data>
  <Data Name="Status">0x0</Data>
</EventData>
```

## 加密类型值
| 十六进制 | 类型 | 风险 |
|---------|------|------|
| 0x17 | RC4-HMAC | Kerberoasting 指标 |
| 0x18 | RC4-HMAC-EXP | Kerberoasting 指标 |
| 0x11 | AES128-CTS-HMAC-SHA1 | 正常 |
| 0x12 | AES256-CTS-HMAC-SHA1 | 正常 |

## 检测逻辑
1. 过滤 TicketEncryptionType = 0x17（RC4）的事件 4769
2. 排除机器账户（ServiceName 以 `$` 结尾）
3. 排除 krbtgt 服务
4. 对来自单一来源的高量 TGS 发出告警（5 分钟内 >10 个唯一 SPN）
5. 与事件 4624 关联进行来源归因

## 事件 ID 4624 - 登录事件（关联）
```xml
<Data Name="TargetUserName">attacker_user</Data>
<Data Name="LogonType">3</Data>
<Data Name="IpAddress">10.0.0.50</Data>
<Data Name="WorkstationName">WORKSTATION1</Data>
```

## MITRE ATT&CK 映射
- T1558.003 - Kerberoasting
- T1558 - 窃取或伪造 Kerberos 票据

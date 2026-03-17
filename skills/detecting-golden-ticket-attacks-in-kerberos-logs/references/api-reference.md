# API 参考：检测 Kerberos 日志中的黄金票据攻击

## 关键 Windows 事件 ID

| 事件 ID | 描述 | 黄金票据信号 |
|---------|------|------------|
| 4768 | TGT 请求（AS-REQ） | RC4 加密，异常域 |
| 4769 | TGS 请求（TGS-REQ） | 无先前 4768，伪造 TGT |
| 4771 | Kerberos 预认证失败 | 不存在的账户（0x6） |

## Kerberos 加密类型

| 代码 | 算法 | 可疑程度 |
|------|------|---------|
| 0x11 | AES128-CTS | 正常（现代） |
| 0x12 | AES256-CTS | 正常（首选） |
| 0x17 | RC4-HMAC | 可疑（Mimikatz 默认值） |
| 0x18 | RC4-HMAC-EXP | 可疑 |

## python-evtx 用法

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml = record.xml()
        # 解析事件 4768、4769、4771
        # 检查 TicketEncryptionType、TargetUserName
```

## Splunk SPL 检测

```spl
index=wineventlog EventCode=4769
| join type=left TargetUserName [
    search index=wineventlog EventCode=4768
    | rename TargetUserName as tgt_user
]
| where isnull(tgt_user)
| table _time TargetUserName ServiceName IpAddress Computer
```

## KQL（Microsoft Sentinel）

```kql
SecurityEvent
| where EventID == 4768
| where TicketEncryptionType in ("0x17", "0x18")
| where TargetUserName !endswith "$"
| project TimeGenerated, TargetUserName, IpAddress, TicketEncryptionType
```

## Mimikatz 黄金票据命令

```
kerberos::golden /user:admin /domain:corp.local /sid:S-1-5-21-... /krbtgt:hash /ptt
```

## CLI 用法

```bash
python agent.py --security-log Security.evtx --domain corp.local
python agent.py --generate-sigma
```

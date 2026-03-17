# 黄金票据伪造检测 API 参考

## Windows 安全事件 ID

### 事件 ID 4768 - TGT 请求（AS-REQ）
```
关键字段：
  TargetUserName        - 申请 TGT 的账户
  TargetDomainName      - 申请账户所属域
  IpAddress             - 来源 IP
  TicketEncryptionType  - 0x12（AES256）、0x11（AES128）、0x17（RC4）
  PreAuthType           - 15 = PA-ENC-TIMESTAMP（正常）
```

### 事件 ID 4769 - TGS 请求（TGS-REQ）
```
关键字段：
  TargetUserName        - 使用票据的账户
  ServiceName           - 目标服务的 SPN
  IpAddress             - 请求方来源 IP
  TicketEncryptionType  - 0x17 = RC4（黄金票据指示符）
  TicketOptions         - Kerberos 票据标志
  LogonGuid             - 与事件 4624 关联
```

## 检测指标

| 指标 | 正常情况 | 黄金票据（Golden Ticket） |
|------|---------|--------------------------|
| TicketEncryptionType | 0x12（AES256） | 0x17（RC4-HMAC） |
| TGT 有效期 | <= 10 小时 | 通常 10+ 年 |
| 无 TGT 的 TGS | 总有 4768 在前 | 存在无 4768 的 4769 |
| 域字段 | 与域匹配 | 可能为空或不正确 |

## Splunk SPL 查询

### RC4 TGS 检测（黄金票据）
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4769
  TicketEncryptionType=0x17
  ServiceName!="krbtgt"
| stats count by TargetUserName, IpAddress, ServiceName
| where count > 3
| sort -count
```

### 孤立 TGS（无前置 TGT）
```spl
index=wineventlog EventCode=4769
| join type=left TargetUserName
  [search index=wineventlog EventCode=4768
   | dedup TargetUserName | fields TargetUserName]
| where isnull(TargetUserName)
| stats count by TargetUserName, IpAddress
```

### krbtgt 服务异常
```spl
index=wineventlog EventCode=4769 ServiceName="krbtgt*"
| table _time, TargetUserName, IpAddress, TicketEncryptionType
```

## Elastic KQL

### Elastic 中的 RC4 降级检测
```kql
event.code: "4769" AND winlog.event_data.TicketEncryptionType: "0x17"
  AND NOT winlog.event_data.ServiceName: "krbtgt"
```

## MITRE ATT&CK

| 技术 | ID | 描述 |
|------|-----|------|
| 窃取或伪造 Kerberos 票据：黄金票据 | T1558.001 | 使用 krbtgt 哈希伪造 TGT |

## CLI 用法
```bash
python agent.py --evtx-xml security_events.xml --output golden_ticket_report.json
python agent.py --show-splunk
python agent.py --evtx-xml events.xml --max-ticket-hours 8
```

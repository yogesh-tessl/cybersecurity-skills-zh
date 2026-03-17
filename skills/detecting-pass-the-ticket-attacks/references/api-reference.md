# 票据传递攻击（Pass-the-Ticket）检测 API 参考

## Windows 安全事件 ID

### 事件 ID 4768 - TGT 请求
```
关键字段：
  TargetUserName      - 申请 TGT 的账户
  TargetDomainName    - 账户所属域
  IpAddress           - 请求来源 IP
  TicketEncryptionType - 0x12（AES256）、0x17（RC4-HMAC）
  PreAuthType         - 15（PA-ENC-TIMESTAMP）
```

### 事件 ID 4769 - TGS 请求
```
关键字段：
  TargetUserName      - 使用票据的账户
  ServiceName         - 请求服务的 SPN
  IpAddress           - 来源 IP
  TicketEncryptionType - 0x17 表示 RC4 降级
  TicketOptions       - Kerberos 票据标志
```

### 事件 ID 4771 - Kerberos 预认证失败
```
关键字段：
  TargetUserName      - 失败的账户
  IpAddress           - 失败来源
  Status              - 0x18（密码错误）、0x12（已过期）
```

## Splunk SPL 查询

### RC4 加密降级检测
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4769
  TicketEncryptionType=0x17
| stats count by TargetUserName, IpAddress, ServiceName
| where count > 3
```

### 跨主机票据复用
```spl
index=wineventlog EventCode=4769
| stats dc(IpAddress) as ip_count, values(IpAddress) as ips
  by TargetUserName
| where ip_count > 1
| sort -ip_count
```

### TGS 请求量异常
```spl
index=wineventlog EventCode=4769
| bin _time span=1h
| stats count by TargetUserName, _time
| eventstats avg(count) as avg_count, stdev(count) as sd by TargetUserName
| where count > avg_count + (3 * sd)
```

## Elastic / KQL 查询

### Elastic 中的 RC4 降级检测
```kql
event.code: "4769" AND winlog.event_data.TicketEncryptionType: "0x17"
```

### Elastic 中的跨主机复用检测
```json
POST security-*/_search
{
  "size": 0,
  "query": { "term": { "event.code": "4769" } },
  "aggs": {
    "by_user": {
      "terms": { "field": "winlog.event_data.TargetUserName" },
      "aggs": {
        "unique_ips": { "cardinality": { "field": "source.ip" } }
      }
    }
  }
}
```

## MITRE ATT&CK 映射

| 技术 | ID | 检测方法 |
|------|-----|---------|
| 使用备用认证材料：票据传递 | T1550.003 | RC4 降级、跨主机复用 |
| 窃取/伪造 Kerberos 票据：Kerberoasting | T1558.003 | SPN 的高 TGS 请求量 |
| 暴力破解：密码喷洒 | T1110.003 | 预认证失败突增 |

## CLI 用法

```bash
# 解析导出的事件日志 XML 并检测 PtT 指标
python agent.py --evtx-xml security_events.xml --output report.json

# 显示 Splunk 检测查询
python agent.py --show-splunk

# 自定义阈值
python agent.py --evtx-xml events.xml --tgs-threshold 30 --preauth-threshold 5
```

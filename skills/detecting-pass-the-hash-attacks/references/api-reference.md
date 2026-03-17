# 检测哈希传递攻击——API 参考

## Windows 事件 ID 4624 字段

| 字段 | 哈希传递信号 |
|------|------------|
| LogonType | 3（网络登录） |
| AuthenticationPackageName | NTLM（非 Kerberos） |
| LogonProcessName | NtLmSsp |
| IpAddress | 认证来源 |
| TargetUserName | 被使用的账户 |

## python-evtx 使用方法

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml = record.xml()
        # 过滤 EventID 4624，LogonType=3，AuthPackage=NTLM
```

## 哈希传递检测逻辑

```python
src_targets = defaultdict(set)
for event in ntlm_logons:
    src_targets[event["source_ip"]].add(event["computer"])
# 当单一来源通过 NTLM 认证到 3 个以上目标时告警
```

## Splunk SPL 检测

```spl
index=wineventlog EventCode=4624 Logon_Type=3
| where Authentication_Package="NTLM"
| stats dc(Computer) as targets by Source_Network_Address, Account_Name
| where targets >= 3
| sort -targets
```

## KQL（Microsoft Sentinel）

```kql
SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| summarize TargetCount=dcount(Computer) by IpAddress, TargetUserName
| where TargetCount >= 3
```

## 缓解措施

```powershell
# 限制 NTLM 认证
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictSendingNTLMTraffic" -Value 2
```

## CLI 使用方法

```bash
python agent.py --security-log Security.evtx
python agent.py --security-log Security.evtx --target-threshold 5
```

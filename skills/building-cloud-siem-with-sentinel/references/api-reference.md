# API 参考：使用 Sentinel 构建云 SIEM

## azure-monitor-query（KQL 查询）

```python
from azure.identity import DefaultAzureCredential
from azure.monitor.query import LogsQueryClient
from datetime import timedelta

credential = DefaultAzureCredential()
client = LogsQueryClient(credential)

response = client.query_workspace(
    workspace_id="WORKSPACE_ID",
    query="SigninLogs | where ResultType == 0 | take 10",
    timespan=timedelta(hours=24),
)
for table in response.tables:
    for row in table.rows:
        print(row)
```

## azure-mgmt-securityinsight

```python
from azure.mgmt.securityinsight import SecurityInsights

client = SecurityInsights(credential, subscription_id)

# 列出分析规则
for rule in client.alert_rules.list(rg, workspace):
    print(rule.display_name, rule.severity)

# 列出事件
for incident in client.incidents.list(rg, workspace):
    print(incident.title, incident.severity)
```

## Sentinel 关键 KQL 模式

```kql
// 不可能的旅行
SigninLogs | where ResultType == 0
| extend Distance = geo_distance_2points(...)

// AWS 凭据滥用
AWSCloudTrail | where EventName == "AssumeRole"
| summarize dcount(SourceIpAddress) by UserIdentityArn

// 威胁情报匹配
let TI = ThreatIntelligenceIndicator | distinct NetworkIP;
CommonSecurityLog | where DestinationIP in (TI)
```

## Sentinel 数据连接器

| 连接器 | 数据表 |
|--------|--------|
| Azure AD | `SigninLogs`, `AuditLogs` |
| AWS CloudTrail | `AWSCloudTrail` |
| Microsoft 365 | `OfficeActivity` |
| Defender for Cloud | `SecurityAlert` |
| Syslog | `Syslog` |
| CEF | `CommonSecurityLog` |

### 参考资料

- azure-monitor-query: https://pypi.org/project/azure-monitor-query/
- azure-mgmt-securityinsight: https://pypi.org/project/azure-mgmt-securityinsight/
- KQL reference: https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/

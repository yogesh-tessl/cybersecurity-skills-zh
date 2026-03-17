# WMI 持久化检测参考

## Sysmon 事件 ID

| 事件 ID | 类型 | 描述 |
|---------|------|------|
| 19 | WmiEventFilter | 记录带 WQL 查询的 WMI EventFilter 创建 |
| 20 | WmiEventConsumer | 记录 WMI EventConsumer 创建（命令/脚本） |
| 21 | WmiEventConsumerToFilter | 记录 EventFilter 与 EventConsumer 的绑定 |

## Sysmon 配置

在 sysmonconfig.xml 中启用 WMI 事件日志：

```xml
<RuleGroup groupRelation="or">
  <WmiEvent onmatch="include">
    <Operation condition="is">Created</Operation>
  </WmiEvent>
</RuleGroup>
```

安装：`sysmon64.exe -accepteula -i sysmonconfig.xml`

## PowerShell WMI 枚举

```powershell
# 列出所有 EventFilter
Get-WmiObject -Namespace root\subscription -Class __EventFilter

# 列出所有 EventConsumer
Get-WmiObject -Namespace root\subscription -Class __EventConsumer

# 列出所有绑定
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding

# 删除特定订阅
Get-WmiObject -Namespace root\subscription -Class __EventFilter -Filter "Name='MalFilter'" | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -Filter "Name='MalConsumer'" | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding | Where-Object {$_.Filter -like '*MalFilter*'} | Remove-WmiObject
```

## 可疑消费者类型

| 消费者类 | 风险 | 描述 |
|---------|------|------|
| CommandLineEventConsumer | 严重 | 执行任意系统命令 |
| ActiveScriptEventConsumer | 严重 | 运行嵌入的 VBScript 或 JScript |
| LogFileEventConsumer | 低 | 写入日志文件 |
| NTEventLogEventConsumer | 低 | 创建 Windows 事件日志条目 |
| SMTPEventConsumer | 中 | 发送邮件通知 |

## Splunk 检测查询

```spl
index=sysmon EventCode IN (19, 20, 21)
| eval event_type=case(EventCode=19, "EventFilter", EventCode=20, "EventConsumer", EventCode=21, "Binding")
| where Consumer_Type IN ("CommandLineEventConsumer", "ActiveScriptEventConsumer")
| stats count by Computer, event_type, Consumer_Type, Destination, User
| where count > 0
```

## Elastic 检测规则

```json
{
  "rule": {
    "name": "WMI Persistence via Event Subscription",
    "query": "event.code:(\"19\" OR \"20\" OR \"21\") AND winlog.event_data.EventType:\"WmiConsumerEvent\" AND winlog.event_data.Type:(\"CommandLineEventConsumer\" OR \"ActiveScriptEventConsumer\")",
    "severity": "high",
    "risk_score": 73,
    "tags": ["ATT&CK T1546.003"]
  }
}
```

## MITRE ATT&CK 映射

- **技术**：T1546.003——事件触发执行：WMI 事件订阅
- **战术**：持久化（Persistence）、权限提升（Privilege Escalation）
- **数据源**：WMI 对象（WMI 创建）、命令执行、进程创建

## Autoruns WMI 选项卡

```cmd
autorunsc64.exe -accepteula -w -nobanner -c
```

输出包含"WMI"类别下的 WMI 订阅，显示过滤器名称、消费者和命令详情。

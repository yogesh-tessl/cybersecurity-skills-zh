# API 参考：实施 CloudTrail 日志分析

## 库

### boto3 -- AWS CloudTrail
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/cloudtrail.html

### 关键方法

| 方法 | 描述 |
|------|------|
| `lookup_events()` | 使用过滤器搜索近期 CloudTrail 事件 |
| `describe_trails()` | 列出已配置的跟踪 |
| `get_trail_status()` | 检查跟踪是否正在记录 |
| `create_trail()` | 创建新的 CloudTrail 跟踪 |
| `start_logging()` / `stop_logging()` | 控制跟踪记录 |
| `get_event_selectors()` | 查看事件类型配置 |
| `put_event_selectors()` | 配置管理/数据事件捕获 |

## 查找属性

| AttributeKey | 描述 |
|-------------|------|
| `EventName` | API 操作名称（如 `RunInstances`） |
| `Username` | IAM 用户或角色名称 |
| `ResourceType` | AWS 资源类型 |
| `ResourceName` | 特定资源标识符 |
| `EventSource` | AWS 服务（如 `ec2.amazonaws.com`） |
| `ReadOnly` | 过滤读取与写入事件 |

## 可疑事件名称

| 事件 | 威胁类别 |
|------|---------|
| `StopLogging` / `DeleteTrail` | 反取证 |
| `CreateUser` / `CreateAccessKey` | 持久化 |
| `AttachUserPolicy` / `PutUserPolicy` | 权限提升 |
| `ConsoleLogin`（失败） | 暴力破解 |
| `RunInstances` | 资源滥用/加密货币挖矿 |
| `AuthorizeSecurityGroupIngress` | 横向移动 |
| `DisableKey` | 勒索软件指标 |

## Athena 查询集成
- 从 CloudTrail S3 日志创建 Athena 表
- 使用 SQL 查询进行超过 90 天 API 限制的历史分析
- 按区域、年、月进行分区以提高性能

## CloudWatch Logs Insights
- `filter eventName = "ConsoleLogin"` -- 登录分析
- `stats count(*) by eventName` -- API 调用频率
- `filter errorCode = "AccessDenied"` -- 权限问题

## 外部参考
- CloudTrail 用户指南: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/
- CloudTrail 日志事件: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html
- Athena + CloudTrail: https://docs.aws.amazon.com/athena/latest/ug/cloudtrail-logs.html

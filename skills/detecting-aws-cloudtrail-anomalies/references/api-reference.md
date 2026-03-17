# API 参考：检测 AWS CloudTrail 异常

## boto3 CloudTrail API

```python
import boto3

client = boto3.client("cloudtrail", region_name="us-east-1")

# 分页事件查询
paginator = client.get_paginator("lookup_events")
pages = paginator.paginate(
    StartTime=datetime(2025, 1, 1),
    EndTime=datetime.utcnow(),
    LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ConsoleLogin"}],
    PaginationConfig={"MaxItems": 500, "PageSize": 50},
)
for page in pages:
    for event in page["Events"]:
        ct = json.loads(event["CloudTrailEvent"])
        print(ct["sourceIPAddress"], event["EventName"])
```

## CloudTrail 事件字段

| 字段 | 位置 | 描述 |
|------|------|------|
| EventName | Event | API 操作名称 |
| EventSource | Event | AWS 服务（如 iam.amazonaws.com） |
| Username | Event | IAM 用户或假设角色 |
| sourceIPAddress | CloudTrailEvent JSON | 调用者 IP 地址 |
| errorCode | CloudTrailEvent JSON | 失败时的错误类型 |
| userAgent | CloudTrailEvent JSON | 客户端 SDK/浏览器 |
| awsRegion | CloudTrailEvent JSON | API 调用所在区域 |

## 需监控的敏感 API 调用

| 事件名称 | 风险 | 原因 |
|----------|------|------|
| StopLogging | 严重 | 禁用 CloudTrail |
| DeleteTrail | 严重 | 删除审计跟踪 |
| CreateAccessKey | 高 | 为用户创建新凭据 |
| AttachUserPolicy | 高 | 权限提升 |
| PutBucketPolicy | 高 | S3 访问变更 |
| ConsoleLogin | 中 | 交互式访问 |
| RunInstances | 中 | 资源创建 |
| AssumeRole | 中 | 角色切换 |

## 速率限制

- lookup_events：每个账户每个区域每秒 2 个请求
- 最大回溯：90 天
- 每页最大结果：50 个事件

## 参考资料

- boto3 CloudTrail: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/cloudtrail.html
- CloudTrail Insights: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-insights-events-with-cloudtrail.html
- LookupEvents API: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html

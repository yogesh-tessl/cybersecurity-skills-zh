# AWS CloudTrail 取证 API 参考

## boto3 CloudTrail 客户端

```python
import boto3
client = boto3.client("cloudtrail", region_name="us-east-1")
```

## lookup_events

```python
response = client.lookup_events(
    LookupAttributes=[
        {"AttributeKey": "Username", "AttributeValue": "compromised-user"},
    ],
    StartTime=datetime(2025, 1, 1),
    EndTime=datetime(2025, 1, 2),
    MaxResults=50,
)
```

### LookupAttributes 键

| AttributeKey | 描述 |
|-------------|-------------|
| EventId | 唯一事件标识符 |
| EventName | AWS API 操作（如 CreateUser、GetObject） |
| ReadOnly | true/false，表示只读 API 调用 |
| Username | IAM 用户或角色会话名称 |
| ResourceType | AWS 资源类型（如 AWS::S3::Object） |
| ResourceName | 访问资源的名称或 ARN |
| EventSource | AWS 服务（如 iam.amazonaws.com） |
| AccessKeyId | API 调用使用的 IAM 访问密钥 |

### 响应结构

```json
{
    "Events": [
        {
            "EventId": "abc123",
            "EventName": "CreateUser",
            "EventTime": "2025-01-01T12:00:00Z",
            "Username": "attacker",
            "CloudTrailEvent": "{\"sourceIPAddress\":\"1.2.3.4\",\"userAgent\":\"aws-cli/2.0\",...}"
        }
    ],
    "NextToken": "..."
}
```

## 分页器用法

```python
paginator = client.get_paginator("lookup_events")
for page in paginator.paginate(
    LookupAttributes=[{"AttributeKey": "AccessKeyId", "AttributeValue": "AKIA..."}],
    StartTime=start, EndTime=end
):
    for event in page["Events"]:
        ct = json.loads(event["CloudTrailEvent"])
        print(ct["sourceIPAddress"], ct["eventName"])
```

## AWS CLI 等效命令

```bash
# 按用户名查询事件
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=compromised-user \
  --start-time 2025-01-01T00:00:00Z \
  --output json

# 按访问密钥查询
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAEXAMPLE \
  --max-results 50
```

## 针对 S3 CloudTrail 日志的 Athena 查询

```sql
SELECT eventtime, eventname, useridentity.arn, sourceipaddress, useragent,
       requestparameters, responseelements, errorcode
FROM cloudtrail_logs
WHERE eventtime BETWEEN '2025-01-01' AND '2025-01-02'
  AND useridentity.accesskeyid = 'AKIAEXAMPLE'
ORDER BY eventtime;
```

## 关键取证事件名称

| 事件名称 | 服务 | 取证意义 |
|-----------|---------|----------------------|
| CreateUser | IAM | 持久化 - 新建用户账户 |
| CreateAccessKey | IAM | 持久化 - 新建凭据 |
| AssumeRole | STS | 横向移动 / 权限提升 |
| GetObject | S3 | 数据外泄 |
| StopLogging | CloudTrail | 反取证 |
| PutBucketPolicy | S3 | 权限修改 |
| RunInstances | EC2 | 挖矿 / C2 基础设施 |
| GetSecretValue | SecretsManager | 凭据窃取 |

## 可疑用户代理

| 用户代理模式 | 工具 |
|-------------------|------|
| `Pacu/...` | AWS 利用框架 |
| `python-requests` | 自定义 Python 脚本 |
| `aws-cli/2.x`（来自异常 IP） | 攻击者机器上的 CLI |
| `Scout Suite` | 云安全评估 |
| `Prowler` | AWS 安全扫描器 |

# S3 数据泄露检测 API 参考

## GuardDuty S3 发现类型

| 发现类型 | 描述 |
|---------|------|
| `Exfiltration:S3/MaliciousIPCaller` | 从已知恶意 IP 访问 S3 |
| `Exfiltration:S3/AnomalousBehavior` | 异常 S3 访问模式 |
| `UnauthorizedAccess:S3/TorIPCaller` | 从 Tor 出口节点访问 S3 |
| `Discovery:S3/AnomalousBehavior` | 异常 ListObjects/HeadBucket 操作 |
| `Impact:S3/AnomalousBehavior.Delete` | 异常对象删除 |

## CloudTrail S3 数据事件

```bash
# 在跟踪上启用 S3 数据事件
aws cloudtrail put-event-selectors --trail-name mgmt-trail \
  --event-selectors '[{"ReadWriteType":"All","DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::sensitive-bucket/"]}]}]'

# 通过 Athena 查询 GetObject 事件
SELECT eventtime, useridentity.arn, requestparameters,
       sourceipaddress, useragent
FROM cloudtrail_logs
WHERE eventname = 'GetObject'
  AND requestparameters LIKE '%sensitive-bucket%'
ORDER BY eventtime DESC
```

## S3 访问监控

```bash
# 检查存储桶策略
aws s3api get-bucket-policy --bucket mybucket

# 检查公开访问屏蔽
aws s3api get-public-access-block --bucket mybucket

# 启用服务器访问日志记录
aws s3api put-bucket-logging --bucket mybucket \
  --bucket-logging-status '{"LoggingEnabled":{"TargetBucket":"log-bucket","TargetPrefix":"s3-logs/"}}'

# 列出存储桶 ACL
aws s3api get-bucket-acl --bucket mybucket
```

## S3 数据事件日志字段

| 字段 | 描述 |
|------|------|
| `eventName` | GetObject、PutObject、DeleteObject、CopyObject |
| `requestParameters.bucketName` | 目标存储桶 |
| `requestParameters.key` | 访问的对象键 |
| `sourceIPAddress` | 调用者 IP |
| `userIdentity.arn` | 调用者身份 |
| `additionalEventData.bytesTransferredOut` | 数据量 |

## Athena 查询 - 检测批量下载

```sql
SELECT useridentity.arn, sourceipaddress,
       COUNT(*) as object_count,
       SUM(CAST(json_extract_scalar(additionaleventdata, '$.bytesTransferredOut') AS bigint)) as bytes_out
FROM cloudtrail_logs
WHERE eventname = 'GetObject'
  AND eventtime > '2024-01-01'
GROUP BY useridentity.arn, sourceipaddress
HAVING COUNT(*) > 100
ORDER BY object_count DESC
```

## 存储桶策略 - 限制为 VPC 端点访问

```json
{
  "Statement": [{
    "Sid": "DenyNonVPC",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::bucket/*",
    "Condition": {"StringNotEquals": {"aws:sourceVpce": "vpce-xxxxx"}}
  }]
}
```

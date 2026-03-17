# 被入侵的云凭据检测 API 参考

## GuardDuty 凭据相关发现

| 发现类型 | 描述 |
|---------|------|
| `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | EC2 实例凭据在 AWS 外部使用 |
| `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` | 从异常位置成功登录控制台 |
| `UnauthorizedAccess:IAMUser/MaliciousIPCaller` | 来自已知恶意 IP 的 API 调用 |
| `Discovery:IAMUser/AnomalousBehavior` | 异常侦察 API 调用模式 |
| `Persistence:IAMUser/AnomalousBehavior` | 异常持久化 API 调用 |
| `InitialAccess:IAMUser/AnomalousBehavior` | 异常初始访问模式 |

## CloudTrail - 凭据滥用调查

```bash
# 按访问密钥查询事件
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAXXXXXXXXXXXXXXXX \
  --start-time 2024-01-01T00:00:00Z --end-time 2024-01-02T00:00:00Z

# 按用户名查询
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=compromised-user

# 深度调查的 Athena 查询
SELECT eventtime, eventsource, eventname, sourceipaddress,
       useridentity.arn, errorcode
FROM cloudtrail_logs
WHERE useridentity.accesskeyid = 'AKIAXXXXXXXXXXXXXXXX'
  AND eventtime > '2024-01-01'
ORDER BY eventtime DESC
```

## IAM 凭据修复

```bash
# 停用访问密钥
aws iam update-access-key --access-key-id AKIAXXXX --user-name user --status Inactive

# 删除访问密钥
aws iam delete-access-key --access-key-id AKIAXXXX --user-name user

# 撤销所有会话（含令牌时间条件的内联拒绝策略）
aws iam put-user-policy --user-name user --policy-name RevokeOldSessions \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"2024-01-15T00:00:00Z"}}}]}'

# 列出用户的所有访问密钥
aws iam list-access-keys --user-name user
```

## 需监控的侦察类 API 调用

```
GetCallerIdentity, ListBuckets, DescribeInstances,
ListUsers, ListRoles, ListAccessKeys, DescribeRegions,
GetAccountAuthorizationDetails, ListFunctions,
DescribeDBInstances, ListSecrets
```

## Azure - 被入侵凭据检测

```bash
# 查询高风险登录
az rest --method GET --url "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers"

# 撤销用户会话
az rest --method POST --url "https://graph.microsoft.com/v1.0/users/{id}/revokeSignInSessions"
```

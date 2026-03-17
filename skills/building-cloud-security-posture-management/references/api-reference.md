# API 参考：构建云安全态势管理

## boto3 - AWS CSPM 检查

### S3 公开访问

```python
s3 = boto3.client("s3")
pab = s3.get_public_access_block(Bucket="my-bucket")
config = pab["PublicAccessBlockConfiguration"]
```

### 未加密的 EBS 卷

```python
ec2 = boto3.client("ec2")
for vol in ec2.describe_volumes()["Volumes"]:
    if not vol["Encrypted"]:
        print(f"未加密: {vol['VolumeId']}")
```

### 开放的安全组

```python
for sg in ec2.describe_security_groups()["SecurityGroups"]:
    for rule in sg["IpPermissions"]:
        for ip in rule.get("IpRanges", []):
            if ip["CidrIp"] == "0.0.0.0/0":
                print(f"开放: {sg['GroupId']} 端口 {rule['FromPort']}")
```

### 未启用 MFA 的 IAM 用户

```python
iam = boto3.client("iam")
for user in iam.list_users()["Users"]:
    mfa = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]
    if not mfa:
        print(f"无 MFA: {user['UserName']}")
```

### 公开 RDS 实例

```python
rds = boto3.client("rds")
for db in rds.describe_db_instances()["DBInstances"]:
    if db["PubliclyAccessible"]:
        print(f"公开 RDS: {db['DBInstanceIdentifier']}")
```

## 关键 CSPM 检查

| 检查 | 服务 | boto3 方法 |
|-------|---------|-------------|
| S3 公开 | S3 | `get_public_access_block()` |
| 未加密 EBS | EC2 | `describe_volumes()` |
| 开放 SG | EC2 | `describe_security_groups()` |
| 无 MFA | IAM | `list_mfa_devices()` |
| 公开 RDS | RDS | `describe_db_instances()` |
| CloudTrail | CloudTrail | `describe_trails()` |

## Steampipe（基于 SQL 的 CSPM）

```sql
select name, region, server_side_encryption_configuration
from aws_s3_bucket
where server_side_encryption_configuration is null;
```

### 参考资料

- boto3: https://boto3.amazonaws.com/v1/documentation/api/latest/
- Prowler: https://github.com/prowler-cloud/prowler
- Steampipe: https://steampipe.io/

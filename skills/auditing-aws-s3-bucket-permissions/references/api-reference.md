# API 参考：审计 AWS S3 存储桶权限

## boto3 S3 客户端

### 列出存储桶

```python
import boto3
s3 = boto3.client("s3")
response = s3.list_buckets()
for bucket in response["Buckets"]:
    print(bucket["Name"], bucket["CreationDate"])
```

### 获取存储桶 ACL

```python
acl = s3.get_bucket_acl(Bucket="my-bucket")
for grant in acl["Grants"]:
    print(grant["Grantee"], grant["Permission"])
```

### 获取/设置 Public Access Block

```python
# 检查设置
resp = s3.get_public_access_block(Bucket="my-bucket")
config = resp["PublicAccessBlockConfiguration"]

# 启用所有阻止
s3.put_public_access_block(
    Bucket="my-bucket",
    PublicAccessBlockConfiguration={
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    },
)
```

### 获取存储桶策略

```python
import json
policy_str = s3.get_bucket_policy(Bucket="my-bucket")["Policy"]
policy = json.loads(policy_str)
for stmt in policy["Statement"]:
    print(stmt["Effect"], stmt["Principal"], stmt["Action"])
```

### 检查加密

```python
enc = s3.get_bucket_encryption(Bucket="my-bucket")
rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
print(rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"])
```

### 检查版本控制

```python
resp = s3.get_bucket_versioning(Bucket="my-bucket")
print(resp.get("Status", "Disabled"))
```

## 安全审计的关键 S3 API 方法

| 方法 | 返回值 |
|--------|---------|
| `list_buckets()` | 账户内所有存储桶 |
| `get_bucket_acl()` | ACL 授权（AllUsers、AuthenticatedUsers） |
| `get_public_access_block()` | 公开访问阻止配置 |
| `get_bucket_policy()` | 存储桶策略 JSON（通配符主体） |
| `get_bucket_encryption()` | 默认加密算法 |
| `get_bucket_versioning()` | 版本控制状态 |
| `get_bucket_logging()` | 访问日志配置 |
| `get_bucket_location()` | 存储桶区域 |

## 需标记的公开授权 URI

| URI | 风险 |
|-----|------|
| `http://acs.amazonaws.com/groups/global/AllUsers` | 公开读/写 |
| `http://acs.amazonaws.com/groups/global/AuthenticatedUsers` | 任意 AWS 账户 |

### 参考资料

- boto3 S3 文档: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3.html
- AWS S3 安全: https://docs.aws.amazon.com/AmazonS3/latest/userguide/security.html

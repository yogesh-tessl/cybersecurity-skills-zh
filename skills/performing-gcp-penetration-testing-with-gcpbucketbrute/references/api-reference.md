# API 参考：使用 GCPBucketBrute 执行 GCP 渗透测试

## GCPBucketBrute — 存储桶枚举

```bash
# 安装
git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute.git
cd GCPBucketBrute
pip install -r requirements.txt

# 未认证扫描
python3 gcpbucketbrute.py -k company-name -u

# 使用服务账号进行认证扫描
python3 gcpbucketbrute.py -k company-name -f /path/to/service-account-key.json

# 使用用户账号认证（使用默认 gcloud 凭据）
python3 gcpbucketbrute.py -k company-name

# 自定义子进程数以提升速度
python3 gcpbucketbrute.py -k company-name -s 10
```

**输出列：** 存储桶名称 | 是否存在 | 是否公开 | 认证访问 | 权限

## gcloud IAM 枚举

```bash
# 列出项目的所有 IAM 绑定
gcloud projects get-iam-policy PROJECT_ID --format=json

# 列出服务账号
gcloud iam service-accounts list --project PROJECT_ID --format=json

# 列出服务账号的用户管理密钥
gcloud iam service-accounts keys list \
  --iam-account SA_EMAIL --managed-by=user --format=json

# 查看角色的权限详情
gcloud iam roles describe roles/editor --format=json

# 测试资源的 IAM 权限
gcloud asset search-all-iam-policies --scope=projects/PROJECT_ID \
  --query="policy:allUsers OR policy:allAuthenticatedUsers"
```

## gsutil 存储桶权限测试

```bash
# 检查存储桶是否可列举
gsutil ls gs://target-bucket/

# 检查存储桶 IAM 策略
gcloud storage buckets get-iam-policy gs://target-bucket --format=json

# 测试特定权限
gsutil acl get gs://target-bucket/
```

## 权限提升权限表

可实现权限提升的危险 IAM 权限：

| 权限 | 风险 |
|------------|------|
| `iam.serviceAccounts.actAs` | 模拟任意服务账号 |
| `iam.serviceAccountKeys.create` | 为任意服务账号创建密钥 |
| `resourcemanager.projects.setIamPolicy` | 为自己授予任意角色 |
| `deploymentmanager.deployments.create` | 以项目服务账号部署 |
| `cloudfunctions.functions.create` | 以函数服务账号执行 |
| `compute.instances.create` | 以任意服务账号启动虚拟机 |

## Google Cloud Storage Python 客户端

```python
from google.cloud import storage

client = storage.Client()
bucket = client.bucket("target-bucket")
# 通过 testIamPermissions 测试权限
permissions = bucket.test_iam_permissions(["storage.objects.list", "storage.objects.get"])
```

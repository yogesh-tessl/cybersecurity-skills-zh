# API 参考：审计 GCP IAM 权限

## google-cloud-asset

### 搜索所有 IAM 策略

```python
from google.cloud import asset_v1

client = asset_v1.AssetServiceClient()
request = asset_v1.SearchAllIamPoliciesRequest(
    scope="organizations/ORG_ID",
    query="policy:roles/owner",
    page_size=500,
)
for result in client.search_all_iam_policies(request=request):
    print(result.resource, result.policy.bindings)
```

### 分析 IAM 策略（谁能访问什么）

```python
request = asset_v1.AnalyzeIamPolicyRequest(
    analysis_query=asset_v1.IamPolicyAnalysisQuery(
        scope="organizations/ORG_ID",
        identity_selector=asset_v1.IamPolicyAnalysisQuery.IdentitySelector(
            identity="user:dev@company.com"
        ),
    )
)
response = client.analyze_iam_policy(request=request)
```

## google-cloud-iam（服务账户）

```python
from google.cloud import iam_admin_v1

client = iam_admin_v1.IAMClient()

# 列出服务账户
request = iam_admin_v1.ListServiceAccountsRequest(name="projects/PROJECT_ID")
for sa in client.list_service_accounts(request=request):
    print(sa.email, sa.disabled)

# 列出用户管理的密钥
key_req = iam_admin_v1.ListServiceAccountKeysRequest(
    name=sa.name,
    key_types=[iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED],
)
```

## google-cloud-resource-manager

```python
from google.cloud import resourcemanager_v3

client = resourcemanager_v3.ProjectsClient()
policy = client.get_iam_policy(request={"resource": "projects/PROJECT_ID"})
for binding in policy.bindings:
    print(binding.role, list(binding.members))
```

## 需标记的关键 GCP IAM 角色

| 角色 | 风险级别 |
|------|-----------|
| `roles/owner` | 严重（完全控制） |
| `roles/editor` | 高（所有服务写访问） |
| `roles/iam.serviceAccountTokenCreator` | 高（冒充） |
| `roles/iam.serviceAccountKeyAdmin` | 高（密钥创建） |

### 参考资料

- google-cloud-asset: https://pypi.org/project/google-cloud-asset/
- google-cloud-iam: https://pypi.org/project/google-cloud-iam/
- google-cloud-resource-manager: https://pypi.org/project/google-cloud-resource-manager/
- GCP IAM 文档: https://cloud.google.com/iam/docs

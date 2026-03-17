# API 参考：实施 GCP 组织策略约束

## gcloud CLI 命令

```bash
# 列出所有组织策略
gcloud org-policies list --organization=ORG_ID

# 描述特定约束
gcloud org-policies describe constraints/compute.vmExternalIpAccess --organization=ORG_ID

# 从 YAML 文件设置策略
gcloud resource-manager org-policies set-policy policy.yaml --organization=ORG_ID

# 设置自定义约束
gcloud org-policies set-custom-constraint custom-constraint.yaml

# 检查项目上的有效策略
gcloud org-policies list --project=PROJECT_ID
```

## 基线安全约束

| 约束 | 类型 | 用途 |
|------|------|------|
| `compute.vmExternalIpAccess` | 列表/拒绝 | 阻止 VM 使用公网 IP |
| `compute.requireOsLogin` | 布尔 | 强制 SSH 使用 OS Login |
| `compute.disableSerialPortAccess` | 布尔 | 禁用串行端口 |
| `storage.uniformBucketLevelAccess` | 布尔 | 统一存储桶 ACL |
| `sql.restrictPublicIp` | 布尔 | 禁止 Cloud SQL 公网访问 |
| `iam.disableServiceAccountKeyCreation` | 布尔 | 强制使用 Workload Identity |
| `gcp.resourceLocations` | 列表/允许 | 限制为已批准区域 |

## 策略 YAML 格式

### 布尔策略
```yaml
constraint: constraints/compute.requireOsLogin
booleanPolicy:
  enforced: true
```

### 列表策略（拒绝所有）
```yaml
constraint: constraints/compute.vmExternalIpAccess
listPolicy:
  allValues: DENY
```

### 列表策略（允许特定值）
```yaml
constraint: constraints/gcp.resourceLocations
listPolicy:
  allowedValues:
    - "in:us-locations"
    - "in:eu-locations"
```

## Terraform 资源

```hcl
resource "google_organization_policy" "example" {
  org_id     = var.org_id
  constraint = "constraints/compute.requireOsLogin"
  boolean_policy { enforced = true }
}
```

### 参考资料

- GCP 组织策略: https://cloud.google.com/resource-manager/docs/organization-policy/overview
- 约束列表: https://cloud.google.com/resource-manager/docs/organization-policy/org-policy-constraints
- CIS GCP 基准: https://www.cisecurity.org/benchmark/google_cloud_computing_platform

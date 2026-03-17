# API 参考：使用 BeyondCorp 实施零信任

## gcloud IAP 命令

```bash
# 在后端服务上启用 IAP
gcloud iap web enable --resource-type=backend-services \
  --service=my-backend --project=my-project

# 获取 IAP IAM 策略
gcloud iap web get-iam-policy --project=my-project

# 添加带访问级别条件的 IAP 访问绑定
gcloud iap web add-iam-policy-binding --project=my-project \
  --member="group:team@example.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition="expression=accessPolicies/123/accessLevels/corp_device,title=CorpDevice"

# 启用所需 API
gcloud services enable iap.googleapis.com
gcloud services enable accesscontextmanager.googleapis.com
gcloud services enable beyondcorp.googleapis.com
```

## Access Context Manager 命令

```bash
# 创建访问策略
gcloud access-context-manager policies create --organization=ORG_ID --title="Corp Policy"

# 创建访问级别（设备 + IP）
gcloud access-context-manager levels create corp_trusted \
  --policy=POLICY_ID --title="Corporate Trusted" \
  --basic-level-spec=level_spec.yaml

# 列出访问级别
gcloud access-context-manager levels list --policy=POLICY_ID --format=json
```

## 访问级别规格（YAML）

```yaml
conditions:
  - ipSubnetworks:
      - "10.0.0.0/8"
      - "172.16.0.0/12"
    devicePolicy:
      requireScreenlock: true
      osConstraints:
        - osType: DESKTOP_WINDOWS
          minimumVersion: "10.0.19041"
        - osType: DESKTOP_MAC
          minimumVersion: "12.0.0"
      allowedEncryptionStatuses:
        - ENCRYPTED
    regions:
      - "US"
      - "GB"
```

## IAP 角色

| 角色 | 描述 |
|------|-------------|
| roles/iap.httpsResourceAccessor | 访问受 IAP 保护的资源 |
| roles/iap.admin | 完整 IAP 管理权限 |
| roles/iap.settingsAdmin | 修改 IAP 设置 |
| roles/iap.tunnelResourceAccessor | 通过 IAP TCP 隧道访问 |

## Python SDK

```python
from google.cloud import iap_v1
client = iap_v1.IdentityAwareProxyAdminServiceClient()
# 列出隧道目标
request = iap_v1.ListTunnelDestGroupsRequest(parent=f"projects/{project}/iap_tunnel/locations/-")
```

## 审计日志查询（Cloud Logging）

```
resource.type="gce_backend_service"
logName="projects/PROJECT/logs/cloudaudit.googleapis.com%2Fdata_access"
protoPayload.methodName="AuthorizeUser"
protoPayload.authenticationInfo.principalEmail!=""
```

### 参考资料

- BeyondCorp Enterprise：https://cloud.google.com/beyondcorp
- IAP 概念：https://cloud.google.com/iap/docs/concepts-overview
- Access Context Manager：https://cloud.google.com/access-context-manager/docs

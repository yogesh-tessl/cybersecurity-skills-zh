# API 参考：实施零信任网络访问

## AWS Verified Access API

| 操作 | 描述 |
|-----------|-------------|
| `ec2.create_verified_access_instance()` | 创建用于 ZTNA 的 Verified Access 实例 |
| `ec2.create_verified_access_trust_provider()` | 注册 OIDC 或设备信任提供程序 |
| `ec2.create_verified_access_group()` | 创建带 Cedar 策略的访问组 |
| `ec2.create_verified_access_endpoint()` | 通过 Verified Access 暴露内部应用 |
| `ec2.describe_verified_access_instances()` | 列出所有 Verified Access 实例 |
| `ec2.modify_verified_access_instance_logging_configuration()` | 启用 CloudWatch 或 S3 日志 |

## GCP Identity-Aware Proxy API

| 操作 | 描述 |
|-----------|-------------|
| `gcloud iap web enable` | 在 App Engine 或后端服务上启用 IAP |
| `gcloud iap web add-iam-policy-binding` | 为用户或组授予 IAP 访问权限 |
| `gcloud access-context-manager levels create` | 创建设备/上下文访问级别 |
| `compute.backendServices.get()` | 检查后端服务的 IAP 状态 |

## Azure 条件访问（MS Graph）

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/identity/conditionalAccess/policies` | POST | 创建条件访问策略 |
| `/identity/conditionalAccess/policies/{id}` | PATCH | 更新策略条件或授权控制 |
| `/identity/conditionalAccess/namedLocations` | GET | 列出受信任的网络位置 |

## AWS 安全组（微分段）

| 操作 | 描述 |
|-----------|-------------|
| `ec2.describe_security_groups()` | 审计入站/出站规则中的开放 CIDR 范围 |
| `ec2.authorize_security_group_ingress()` | 按源安全组添加最小权限入站规则 |
| `ec2.revoke_security_group_ingress()` | 删除过于宽松的规则 |

## 关键库

- **boto3**：AWS Python SDK — Verified Access 和 EC2 安全组 API
- **google-cloud-compute**：GCP Compute 客户端，用于后端服务 IAP 检查
- **azure-identity + azure-mgmt-network**：Azure 私有端点管理
- **msgraph-sdk**：Microsoft Graph SDK，用于条件访问策略

## 配置

| 变量 | 描述 |
|----------|-------------|
| `AWS_PROFILE` | 具有 `ec2:Describe*` 和 `ec2:Create*` 权限的 AWS CLI 配置文件 |
| `GOOGLE_CLOUD_PROJECT` | 用于 IAP 配置的 GCP 项目 ID |
| `AZURE_TENANT_ID` | 用于条件访问策略的 Azure AD 租户 |

## 参考资料

- [AWS Verified Access 文档](https://docs.aws.amazon.com/verified-access/)
- [GCP Identity-Aware Proxy](https://cloud.google.com/iap/docs)
- [Azure 条件访问](https://learn.microsoft.com/en-us/entra/identity/conditional-access/)
- [BeyondCorp Enterprise](https://cloud.google.com/beyondcorp-enterprise/docs)

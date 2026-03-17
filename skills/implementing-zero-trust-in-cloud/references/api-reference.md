# API 参考：在云中实施零信任架构

## 库

### boto3（AWS 零信任检查）
- **安装**: `pip install boto3`
- IAM: `list_users()`, `list_mfa_devices()`, `get_account_summary()`
- EC2: `describe_instances()`, `describe_security_groups()`
- S3: `get_bucket_encryption()`, `get_public_access_block()`
- CloudTrail: `describe_trails()`, `get_trail_status()`

### azure-identity + azure-mgmt-authorization
- **安装**: `pip install azure-identity azure-mgmt-authorization`
- `AuthorizationManagementClient` -- RBAC 角色分配
- `DefaultAzureCredential()` -- 自动检测认证

### google-cloud-compute
- **安装**: `pip install google-cloud-compute`
- `FirewallsClient` -- VPC 防火墙规则审计
- `InstancesClient` -- VM 网络配置

## 零信任支柱（NIST SP 800-207）

| 支柱 | 关键检查项 |
|--------|-----------|
| 身份（Identity） | MFA 实施、最小权限、条件访问 |
| 设备（Device） | 合规策略、MDM、证书身份 |
| 网络（Network） | 微分段、私有端点、无公网 IP |
| 应用（Application） | OAuth2/OIDC、API 网关认证、无 VPN 依赖 |
| 数据（Data） | 静态/传输加密、DLP、数据分类 |
| 可见性（Visibility） | 集中日志、SIEM、UEBA、实时告警 |

## AWS 零信任服务

| 服务 | 零信任功能 |
|---------|-------------------|
| IAM Identity Center | 集中身份和 SSO |
| VPC PrivateLink | 私有服务连接 |
| Verified Access | 基于身份的应用访问 |
| Security Hub | 持续态势评估 |
| GuardDuty | 威胁检测和监控 |
| CloudTrail | API 活动审计日志 |

## Azure 零信任服务

| 服务 | 零信任功能 |
|---------|-------------------|
| Entra ID Conditional Access | 基于策略的访问决策 |
| Azure Private Link | 私有端点连接 |
| Microsoft Defender for Cloud | CSPM 和 CWP |
| Azure Sentinel | SIEM 和 SOAR |

## GCP 零信任服务

| 服务 | 零信任功能 |
|---------|-------------------|
| BeyondCorp Enterprise | 身份感知代理 |
| VPC Service Controls | API 级别边界 |
| Binary Authorization | 容器镜像信任 |
| Security Command Center | 云态势管理 |

## 成熟度级别
- **传统（Traditional）**：基于边界、依赖 VPN、隐式信任
- **初级（Initial）**：部分身份验证、局部分段
- **高级（Advanced）**：持续验证、微分段、全面加密

## 外部参考
- NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final
- Google BeyondCorp: https://cloud.google.com/beyondcorp
- AWS Verified Access: https://docs.aws.amazon.com/verified-access/
- Azure Zero Trust: https://learn.microsoft.com/en-us/security/zero-trust/
- CISA Zero Trust Maturity Model: https://www.cisa.gov/zero-trust-maturity-model

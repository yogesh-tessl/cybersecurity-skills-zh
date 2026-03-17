# API 参考：实施 Azure Defender for Cloud

## 库

### azure-mgmt-security
- **安装**: `pip install azure-mgmt-security azure-identity`
- **文档**: https://learn.microsoft.com/en-us/python/api/azure-mgmt-security/

### azure-identity
- **安装**: `pip install azure-identity`
- `DefaultAzureCredential()` -- 自动检测凭据（CLI、托管标识、环境变量）

## SecurityCenter 客户端方法

| 方法 | 描述 |
|------|------|
| `pricings.list()` | 列出 Defender 计划定价层 |
| `pricings.update()` | 启用/禁用 Defender 计划 |
| `secure_scores.list()` | 获取当前安全评分 |
| `secure_score_controls.list()` | 列出包含健康状况计数的评分控制项 |
| `assessments.list(scope)` | 列出某个范围内的安全评估 |
| `assessments.get(resource_id, name)` | 获取特定评估详情 |
| `alerts.list()` | 列出所有安全告警 |
| `alerts.update_subscription_level_state_to_dismiss()` | 关闭告警 |
| `regulatory_compliance_standards.list()` | 列出合规标准 |
| `regulatory_compliance_controls.list()` | 每个标准的控制项 |
| `jit_network_access_policies.list()` | JIT 虚拟机访问策略 |
| `jit_network_access_policies.initiate()` | 申请 JIT 访问 |
| `auto_provisioning_settings.list()` | 自动预置状态 |

## Defender 计划名称

| 计划 | `name` 参数 |
|------|------------|
| CSPM | `CloudPosture` |
| 服务器 | `VirtualMachines` |
| 容器 | `Containers` |
| 存储 | `StorageAccounts` |
| SQL | `SqlServers` |
| Key Vault | `KeyVaults` |
| App Service | `AppServices` |
| DNS | `Dns` |

## 严重程度级别
- `High`（高）、`Medium`（中）、`Low`（低）

## 合规标准
- CIS Azure 2.0: `CIS-Azure-2.0`
- PCI DSS 4.0: `PCI-DSS-4.0`
- NIST 800-53 r5: `NIST-SP-800-53-R5`
- SOC 2: `SOC-2`

## Azure CLI 等效命令
- `az security pricing create --name VirtualMachines --tier standard`
- `az security assessment list`
- `az security alert list`
- `az security secure-score list`

## 外部参考
- Defender for Cloud 文档: https://learn.microsoft.com/en-us/azure/defender-for-cloud/
- Python SDK 参考: https://learn.microsoft.com/en-us/python/api/azure-mgmt-security/
- REST API: https://learn.microsoft.com/en-us/rest/api/defenderforcloud/

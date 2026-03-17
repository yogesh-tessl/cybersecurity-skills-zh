# Azure 存储账户错误配置检测参考

## SDK 安装

```bash
pip install azure-mgmt-storage azure-identity
```

## StorageManagementClient 初始化

```python
from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient

client = StorageManagementClient(
    credential=DefaultAzureCredential(),
    subscription_id="<subscription-id>"
)
```

## 关键操作

### 列出所有存储账户

```python
for account in client.storage_accounts.list():
    print(account.name, account.location, account.kind)
```

### 获取存储账户属性

```python
account = client.storage_accounts.get_properties(
    resource_group_name="myResourceGroup",
    account_name="mystorageaccount"
)
```

### 列出 Blob 容器

```python
containers = client.blob_containers.list(
    resource_group_name="myResourceGroup",
    account_name="mystorageaccount"
)
for container in containers:
    print(container.name, container.public_access)
```

## 需审计的安全属性

| 属性 | 安全值 | 错误配置的风险 |
|------|--------|--------------|
| `allow_blob_public_access` | `False` | 严重 — 数据暴露于互联网 |
| `enable_https_traffic_only` | `True` | 高 — 凭据以明文发送 |
| `minimum_tls_version` | `TLS1_2` | 高 — 易受降级攻击 |
| `encryption.services.blob.enabled` | `True` | 高 — 静态数据未加密 |
| `encryption.key_source` | `Microsoft.Keyvault` | 低 — Microsoft 管理的密钥控制较少 |
| `network_rule_set.default_action` | `Deny` | 高 — 存储对所有网络开放 |
| `encryption.require_infrastructure_encryption` | `True` | 低 — 没有双重加密 |

## 容器公开访问级别

| 级别 | 描述 | 风险 |
|------|------|------|
| `None` | 私有，无公开访问 | 安全 |
| `Blob` | 仅 blob 的匿名读取 | 高 |
| `Container` | 容器和 blob 的匿名读取 | 严重 |

## Azure CLI 等效命令

```bash
# 列出存储账户
az storage account list --query "[].{name:name, publicAccess:allowBlobPublicAccess, httpsOnly:enableHttpsTrafficOnly, minTls:minimumTlsVersion}" -o table

# 检查特定账户
az storage account show -n mystorageaccount -g myResourceGroup

# 列出具有访问级别的容器
az storage container list --account-name mystorageaccount --query "[].{name:name, publicAccess:properties.publicAccess}" -o table

# 禁用公开 blob 访问
az storage account update -n mystorageaccount -g myResourceGroup --allow-blob-public-access false

# 设置最低 TLS 版本
az storage account update -n mystorageaccount -g myResourceGroup --min-tls-version TLS1_2
```

## CIS Azure Benchmark 控制项

| 控制项 | 描述 |
|--------|------|
| 3.1 | 确保启用"需要安全传输" |
| 3.7 | 确保默认网络访问规则设置为拒绝 |
| 3.8 | 确保启用"受信任的 Microsoft 服务" |
| 3.10 | 确保为 Blob 服务启用存储日志记录 |
| 3.12 | 确保定期重新生成存储账户访问密钥 |

## 环境变量

| 变量 | 描述 |
|------|------|
| `AZURE_SUBSCRIPTION_ID` | 目标 Azure 订阅 |
| `AZURE_CLIENT_ID` | 服务主体应用程序 ID |
| `AZURE_TENANT_ID` | Azure AD 租户 ID |
| `AZURE_CLIENT_SECRET` | 服务主体密钥 |

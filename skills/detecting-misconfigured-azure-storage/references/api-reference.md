# Azure 存储错误配置检测 API 参考

## Azure CLI - 存储账户枚举

```bash
# 列出所有存储账户
az storage account list --query "[].{name:name, rg:resourceGroup, https:enableHttpsTrafficOnly, tls:minimumTlsVersion, publicAccess:allowBlobPublicAccess}" -o table

# 显示账户详情
az storage account show --name mystorageacct --resource-group myrg

# Resource Graph 跨订阅查询
az graph query -q "Resources | where type == 'microsoft.storage/storageaccounts' | project name, properties.allowBlobPublicAccess, properties.minimumTlsVersion"
```

## 容器访问级别检查

```bash
# 列出容器及访问级别
az storage container list --account-name mystorageacct \
  --query "[].{name:name, access:properties.publicAccess}" -o table

# 将容器设置为私有
az storage container set-permission --name mycontainer \
  --account-name mystorageacct --public-access off
```

## 网络规则

```bash
# 显示网络规则
az storage account network-rule list --account-name mystorageacct --resource-group myrg

# 将默认操作设置为 Deny
az storage account update --name mystorageacct --resource-group myrg \
  --default-action Deny

# 添加 IP 规则
az storage account network-rule add --account-name mystorageacct \
  --resource-group myrg --ip-address 203.0.113.0/24
```

## 安全设置

```bash
# 强制仅 HTTPS
az storage account update --name mystorageacct -g myrg --https-only true

# 设置最低 TLS 1.2
az storage account update --name mystorageacct -g myrg --min-tls-version TLS1_2

# 禁用公开 blob 访问
az storage account update --name mystorageacct -g myrg --allow-blob-public-access false

# 启用软删除
az storage blob service-properties delete-policy update \
  --account-name mystorageacct --enable true --days-retained 14
```

## Azure 存储安全检查清单

| 检查项 | CLI 命令 | 期望值 |
|-------|---------|-------|
| 仅 HTTPS | `show --query enableHttpsTrafficOnly` | `true` |
| TLS 1.2+ | `show --query minimumTlsVersion` | `TLS1_2` |
| 禁止公开访问 | `show --query allowBlobPublicAccess` | `false` |
| 网络默认拒绝 | `network-rule list` | `defaultAction: Deny` |
| 已启用日志记录 | `storage logging show` | 所有服务已启用 |
| 已启用软删除 | `blob service-properties` | 已启用 7-14 天 |

## Defender for Storage 告警

| 告警 | 描述 |
|------|------|
| 匿名访问存储 | 未经身份验证的 blob 访问 |
| 异常数据提取 | 异常下载量 |
| 来自 Tor 出口节点的访问 | 通过 Tor 访问存储 |
| 异常访问模式 | 来自意外位置的访问 |

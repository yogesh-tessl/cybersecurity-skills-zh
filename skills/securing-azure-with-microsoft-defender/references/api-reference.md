# API 参考：使用 Microsoft Defender 保护 Azure

## Azure CLI 安全命令

### Defender 计划
```bash
az security pricing list                    # 列出所有 Defender 计划状态
az security pricing create --name <plan> --tier Standard  # 启用某个计划
```

### 安全分数（Secure Score）
```bash
az security secure-score list               # 获取当前安全分数
az security secure-score-controls list      # 列出分数控制类别
```

### 评估（Assessments）
```bash
az security assessment list                 # 列出所有安全评估
az security assessment show --name <id>     # 获取评估详情
```

### 告警（Alerts）
```bash
az security alert list                      # 列出活跃安全告警
az security alert update --name <id> --status Dismissed  # 更新告警状态
```

### 安全联系人（Security Contacts）
```bash
az security contact create --name default --email soc@company.com --alert-notifications on
```

## Azure Resource Graph（攻击路径）
```bash
az graph query -q "securityresources | where type == 'microsoft.security/attackpaths'"
```

## Defender 计划名称

| 计划名称 | 保护范围 |
|----------|----------|
| `VirtualMachines` | 服务器（P1/P2） |
| `Containers` | AKS、ACR、容器运行时 |
| `StorageAccounts` | Blob、文件、队列存储 |
| `SqlServers` | Azure SQL 数据库 |
| `CosmosDbs` | Cosmos DB 账户 |
| `KeyVaults` | Key Vault 操作 |
| `AppServices` | App Service/Functions |
| `Dns` | DNS 层保护 |
| `Arm` | Azure 资源管理器 |

## JIT 虚拟机访问
```bash
az security jit-policy create --resource-group <rg> --location <loc> --name default \
  --virtual-machines '[{"id": "<vm-resource-id>", "ports": [{"number": 22, ...}]}]'
```

## 参考资料
- Defender for Cloud 文档: https://learn.microsoft.com/en-us/azure/defender-for-cloud/
- Azure CLI 安全参考: https://learn.microsoft.com/en-us/cli/azure/security
- 安全分数概述: https://learn.microsoft.com/en-us/azure/defender-for-cloud/secure-score-security-controls

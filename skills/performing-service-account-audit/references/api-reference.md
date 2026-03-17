# API 参考：服务账户审计

## Active Directory PowerShell Cmdlet

| Cmdlet | 描述 |
|--------|------|
| `Get-ADUser -Filter {ServicePrincipalName -ne '$null'}` | 查找具有 SPN 的账户 |
| `Get-ADServiceAccount -Filter *` | 列出托管服务账户 |
| `Get-ADGroupMember -Identity "Domain Admins"` | 列出特权组成员 |
| `Search-ADAccount -PasswordNeverExpires` | 查找永不过期密码 |
| `Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00` | 查找非活跃账户 |

## AWS IAM CLI 命令

| 命令 | 描述 |
|------|------|
| `aws iam list-users` | 列出所有 IAM 用户 |
| `aws iam list-access-keys --user-name <name>` | 列出用户访问密钥 |
| `aws iam get-access-key-last-used --access-key-id <id>` | 检查密钥最后使用日期 |
| `aws iam list-user-policies --user-name <name>` | 列出内联策略 |
| `aws iam list-attached-user-policies --user-name <name>` | 列出托管策略 |
| `aws iam generate-credential-report` | 生成凭据报告 |

## Azure CLI 命令

| 命令 | 描述 |
|------|------|
| `az ad sp list --all` | 列出所有服务主体 |
| `az ad app list --all` | 列出所有应用注册 |
| `az ad app credential list --id <app-id>` | 列出凭据过期信息 |

## 风险分类

| 级别 | 分数范围 | 标准 |
|------|---------|------|
| 严重 | >= 40 | 域管理员 + 陈旧密码 + 无负责人 |
| 高危 | 25-39 | 特权组成员或孤立账户 |
| 中危 | 10-24 | 密码年龄超期或 PasswordNeverExpires |
| 低危 | 0-9 | 标准权限，托管凭据 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | stdlib | 执行 PowerShell 和 AWS CLI 命令 |
| `json` | stdlib | 解析 CLI 输出 |
| `ldap3` | >=2.9 | 直接 LDAP 查询 Active Directory |
| `boto3` | >=1.26 | AWS IAM 程序化访问 |

## 参考资料

- NIST SP 800-53 AC-2：账户管理
- CIS Active Directory 基准
- AWS IAM 最佳实践：https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html
- Microsoft gMSA：https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview

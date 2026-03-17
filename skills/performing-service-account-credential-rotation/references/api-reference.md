# API 参考：服务账户凭据轮换

## AWS IAM CLI 密钥轮换

| 命令 | 描述 |
|------|------|
| `aws iam create-access-key --user-name <user>` | 创建新访问密钥 |
| `aws iam list-access-keys --user-name <user>` | 列出现有密钥 |
| `aws iam update-access-key --access-key-id <id> --status Inactive` | 停用旧密钥 |
| `aws iam delete-access-key --access-key-id <id> --user-name <user>` | 删除旧密钥 |

## Azure AD CLI 凭据轮换

| 命令 | 描述 |
|------|------|
| `az ad app credential reset --id <app-id> --years 1` | 生成新客户端密钥 |
| `az ad app credential list --id <app-id>` | 列出当前凭据 |
| `az ad app credential delete --id <app-id> --key-id <key-id>` | 删除旧凭据 |

## HashiCorp Vault 数据库密钥引擎

| 端点 | 方法 | 描述 |
|------|------|------|
| `/v1/database/creds/{role}` | GET | 生成动态数据库凭据 |
| `/v1/database/config/{name}` | POST | 配置数据库连接 |
| `/v1/database/roles/{name}` | POST | 创建动态凭据角色 |
| `/v1/sys/leases/revoke` | PUT | 撤销动态凭据租约 |

### Vault 请求头

| 头 | 值 |
|----|----|
| `X-Vault-Token` | Vault 认证令牌 |
| `Content-Type` | `application/json` |

## GCP 服务账户密钥轮换

| 命令 | 描述 |
|------|------|
| `gcloud iam service-accounts keys create` | 创建新密钥 |
| `gcloud iam service-accounts keys list --iam-account <sa>` | 列出密钥 |
| `gcloud iam service-accounts keys delete <key-id>` | 删除旧密钥 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | stdlib | 执行 AWS/Azure/GCP CLI 命令 |
| `requests` | >=2.28 | HashiCorp Vault HTTP API 调用 |
| `hvac` | >=2.1 | HashiCorp Vault Python 客户端 |
| `boto3` | >=1.26 | AWS IAM 程序化密钥轮换 |

## 参考资料

- AWS Secrets Manager 轮换：https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html
- HashiCorp Vault 数据库引擎：https://developer.hashicorp.com/vault/docs/secrets/databases
- Azure Key Vault 轮换：https://learn.microsoft.com/en-us/azure/key-vault/secrets/tutorial-rotation
- GCP 密钥轮换：https://cloud.google.com/iam/docs/key-rotation

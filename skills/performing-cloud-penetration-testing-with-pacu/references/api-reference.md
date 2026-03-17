# API 参考：使用 Pacu 执行云渗透测试

## Pacu CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `pacu --new-session <name>` | 创建新的 Pacu 会话 |
| `pacu --session <name> --module-name <module>` | 运行特定模块 |
| `pacu --session <name> --list-modules` | 列出所有可用模块 |
| `pacu --session <name> --module-name <module> --module-args "<args>"` | 带参数运行模块 |

## Pacu IAM 模块

| 模块 | 描述 |
|--------|-------------|
| `iam__enum_users_roles_policies_groups` | 完整 IAM 枚举 |
| `iam__privesc_scan` | 扫描 21+ 种权限提升向量 |
| `iam__backdoor_users_keys` | 测试创建访问密钥的能力 |
| `iam__backdoor_assume_role` | 测试角色担任能力 |

## Pacu 枚举模块

| 模块 | 描述 |
|--------|-------------|
| `ec2__enum` | 枚举 EC2 实例、安全组和 VPC |
| `s3__enum` | 枚举 S3 存储桶并检查权限 |
| `lambda__enum` | 枚举 Lambda 函数及配置 |
| `secretsmanager__enum` | 枚举 Secrets Manager 密钥 |

## boto3 备用方法

| 方法 | 描述 |
|--------|-------------|
| `sts.get_caller_identity()` | 识别当前凭据 |
| `iam.list_users()` | 枚举 IAM 用户 |
| `iam.get_policy_version()` | 分析策略文档 |

## 关键库

- **pacu** (`pip install pacu`)：Rhino Security Labs 开发的 AWS 利用框架
- **boto3** (`pip install boto3`)：AWS SDK，用于直接 API 枚举备用方案
- **subprocess**（标准库）：以子进程方式执行 Pacu 模块

## 配置

| 变量 | 描述 |
|----------|-------------|
| `AWS_PROFILE` | 带测试凭据的 AWS CLI 配置文件 |
| `AWS_ACCESS_KEY_ID` | Pacu 会话的访问密钥 |
| `AWS_SECRET_ACCESS_KEY` | Pacu 会话的密钥 |
| `AWS_DEFAULT_REGION` | 默认 AWS 区域 |

## Pacu 会话数据

| 文件 | 描述 |
|------|-------------|
| `~/.pacu/sessions/<name>/` | 包含枚举数据的会话目录 |
| `~/.pacu/sessions/<name>/downloads/` | 模块下载的文件 |

## 参考资料

- [Pacu GitHub](https://github.com/RhinoSecurityLabs/pacu)
- [Pacu Wiki](https://github.com/RhinoSecurityLabs/pacu/wiki)
- [Rhino Security: AWS 权限提升](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)
- [AWS 渗透测试政策](https://aws.amazon.com/security/penetration-testing/)

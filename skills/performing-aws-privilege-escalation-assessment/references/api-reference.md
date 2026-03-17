# API 参考：执行 AWS 权限提升评估

## AWS IAM API（boto3）

| 方法 | 描述 |
|--------|-------------|
| `iam.list_users()` | 枚举所有 IAM 用户 |
| `iam.list_attached_user_policies(UserName)` | 列出附加到用户的托管策略 |
| `iam.list_user_policies(UserName)` | 列出用户的内联策略 |
| `iam.get_policy_version(PolicyArn, VersionId)` | 获取策略文档进行分析 |
| `iam.list_roles()` | 枚举所有 IAM 角色 |
| `iam.list_attached_role_policies(RoleName)` | 列出角色的托管策略 |
| `iam.list_groups_for_user(UserName)` | 列出用户的组成员关系 |
| `iam.simulate_principal_policy(PolicySourceArn, ActionNames)` | 测试权限 |

## AWS STS API

| 方法 | 描述 |
|--------|-------------|
| `sts.get_caller_identity()` | 识别当前主体（用户/角色/账户） |
| `sts.assume_role(RoleArn, RoleSessionName)` | 担任角色用于权限提升测试 |

## Pacu 模块（CLI）

| 模块 | 描述 |
|--------|-------------|
| `iam__enum_users_roles_policies_groups` | 完整 IAM 枚举 |
| `iam__privesc_scan` | 扫描 21+ 种权限提升向量 |
| `iam__backdoor_users_keys` | 测试访问密钥创建能力 |
| `lambda__backdoor_new_roles` | 测试基于 Lambda 的提升 |

## 关键库

- **boto3** (`pip install boto3`)：AWS SDK，用于 IAM、STS 和服务枚举
- **pacu** (`pip install pacu`)：AWS 利用框架（基于 CLI）
- **pmapper**（Principal Mapper）：基于图谱的 IAM 权限分析
- **cloudfox**：用于 AWS 枚举的云渗透测试工具

## 危险 IAM 操作

| 操作 | 提升向量 |
|--------|-------------------|
| `iam:CreatePolicyVersion` | 创建具有管理员权限的新策略版本 |
| `iam:AttachUserPolicy` | 向自身附加 AdministratorAccess |
| `iam:PassRole` + `lambda:CreateFunction` | 创建带特权角色的 Lambda |
| `iam:PutUserPolicy` | 向自身添加内联管理员策略 |
| `sts:AssumeRole` | 担任权限更高的角色 |
| `iam:UpdateAssumeRolePolicy` | 修改角色信任以允许自我担任 |

## 配置

| 变量 | 描述 |
|----------|-------------|
| `AWS_PROFILE` | 带测试凭据的 AWS CLI 配置文件 |
| `AWS_DEFAULT_REGION` | API 调用的默认 AWS 区域 |

## 参考资料

- [Rhino Security: AWS IAM 权限提升](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)
- [Pacu GitHub](https://github.com/RhinoSecurityLabs/pacu)
- [AWS IAM API 参考](https://docs.aws.amazon.com/IAM/latest/APIReference/)
- [Principal Mapper](https://github.com/nccgroup/PMapper)

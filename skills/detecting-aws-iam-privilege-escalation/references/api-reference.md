# AWS IAM 权限提升检测 API 参考

## boto3 IAM API

```python
import boto3

iam = boto3.client("iam")

# 下载完整账户授权详情
paginator = iam.get_paginator("get_account_authorization_details")
for page in paginator.paginate():
    users = page["UserDetailList"]
    roles = page["RoleDetailList"]
    policies = page["Policies"]

# 获取特定策略版本
policy = iam.get_policy_version(
    PolicyArn="arn:aws:iam::123456789012:policy/MyPolicy",
    VersionId="v2"
)
```

## Cloudsplaining CLI

```bash
# 安装
pip install cloudsplaining

# 下载账户授权详情
cloudsplaining download --profile myprofile

# 扫描授权文件中的权限提升
cloudsplaining scan --input-file default.json --output results/

# 扫描单个策略文件
cloudsplaining scan-policy-file --input-file policy.json
```

## 已知权限提升向量

| 向量 | 所需权限 | 风险 |
|------|---------|------|
| CreatePolicyVersion | `iam:CreatePolicyVersion` | 严重 |
| AttachUserPolicy | `iam:AttachUserPolicy` | 严重 |
| PutUserPolicy | `iam:PutUserPolicy` | 严重 |
| PassRole + Lambda | `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` | 严重 |
| PassRole + EC2 | `iam:PassRole`, `ec2:RunInstances` | 严重 |
| UpdateAssumeRolePolicy | `iam:UpdateAssumeRolePolicy` | 严重 |
| PassRole + CloudFormation | `iam:PassRole`, `cloudformation:CreateStack` | 高 |
| PassRole + SSM | `iam:PassRole`, `ssm:SendCommand` | 严重 |

## AWS CLI IAM 审计命令

```bash
# 列出所有附加了策略的用户
aws iam list-users --output json

# 获取用户的内联策略
aws iam list-user-policies --user-name admin

# 获取附加的托管策略
aws iam list-attached-user-policies --user-name admin

# 模拟策略评估
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::123456789012:user/admin \
  --action-names iam:CreatePolicyVersion iam:AttachUserPolicy

# 获取账户授权详情（完整导出）
aws iam get-account-authorization-details > auth-details.json
```

## Parliament（策略检查）

```bash
pip install parliament
parliament --file policy.json
```

# 云基础设施渗透测试 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| boto3 | `pip install boto3` | AWS Python SDK — EC2、S3、IAM、安全组枚举 |
| ScoutSuite | `pip install scoutsuite` | 多云安全审计工具 |
| pacu | `pip install pacu` | 用于渗透测试的 AWS 利用框架 |

## boto3 关键方法

| 方法 | 描述 |
|------|------|
| `ec2.describe_security_groups()` | 列出所有安全组及其入站/出站规则 |
| `ec2.describe_instances()` | 枚举带元数据选项的 EC2 实例 |
| `s3.list_buckets()` | 列出账户中所有 S3 存储桶 |
| `s3.get_bucket_acl(Bucket=name)` | 检查存储桶 ACL 是否开放公共访问 |
| `s3.get_bucket_policy(Bucket=name)` | 获取存储桶资源策略 JSON |
| `iam.list_users()` | 枚举所有 IAM 用户 |
| `iam.list_attached_user_policies(UserName=u)` | 列出附加到用户的托管策略 |
| `iam.list_access_keys(UserName=u)` | 列出附带创建日期的访问密钥 |
| `iam.simulate_principal_policy()` | 测试主体的有效权限 |
| `sts.get_caller_identity()` | 标识当前凭证（账号、ARN） |

## ScoutSuite CLI

```bash
scout aws --no-browser --report-dir ./report
scout azure --cli --no-browser
scout gcp --no-browser
```

## 关键常量

| 常量 | 值 |
|------|-----|
| 需要 IMDSv2 | `HttpTokens: "required"` |
| 公开 ACL URI | `http://acs.amazonaws.com/groups/global/AllUsers` |
| 管理员策略 ARN | `arn:aws:iam::aws:policy/AdministratorAccess` |

## 外部参考资料

- [AWS 渗透测试政策](https://aws.amazon.com/security/penetration-testing/)
- [ScoutSuite 文档](https://github.com/nccgroup/ScoutSuite/wiki)
- [Pacu Wiki](https://github.com/RhinoSecurityLabs/pacu/wiki)
- [boto3 EC2 参考](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2.html)

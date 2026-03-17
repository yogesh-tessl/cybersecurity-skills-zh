# AWS Verified Access ZTNA — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| boto3 | `pip install boto3` | AWS SDK — EC2 Verified Access API |

## 关键 boto3 EC2 方法

| 方法 | 描述 |
|------|------|
| `describe_verified_access_instances()` | 列出 VA 实例 |
| `describe_verified_access_groups()` | 列出带策略的 VA 组 |
| `describe_verified_access_endpoints()` | 列出 VA 应用端点 |
| `describe_verified_access_trust_providers()` | 列出身份/设备信任提供商 |
| `create_verified_access_instance()` | 创建新 VA 实例 |
| `create_verified_access_group(VerifiedAccessInstanceId=)` | 在实例下创建组 |
| `create_verified_access_endpoint()` | 通过 VA 暴露应用 |
| `modify_verified_access_group_policy()` | 更新 Cedar 策略文档 |

## Cedar 策略语言

```cedar
permit(principal, action, resource)
when {
    context.identity.groups has "engineering" &&
    context.identity.email.address like "*@company.com" &&
    context.device.status == "compliant"
};
```

## 信任提供商类型

| 类型 | 描述 |
|------|------|
| user / iam-identity-center | AWS IAM Identity Center OIDC |
| user / oidc | 第三方 OIDC 提供商 |
| device / jamf | Jamf 设备信任 |
| device / crowdstrike | CrowdStrike 设备态势 |

## 外部参考

- [AWS Verified Access 文档](https://docs.aws.amazon.com/verified-access/)
- [Cedar 策略语言](https://www.cedarpolicy.com/en)
- [boto3 EC2 Verified Access](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/describe_verified_access_instances.html)

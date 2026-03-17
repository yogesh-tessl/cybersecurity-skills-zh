# API 参考：使用 CIS Benchmarks 审计云环境

## boto3 - AWS CIS 检查

### IAM 账户摘要（root 密钥、MFA）

```python
import boto3
iam = boto3.client("iam")
summary = iam.get_account_summary()["SummaryMap"]
print("Root 访问密钥:", summary["AccountAccessKeysPresent"])
print("Root MFA:", summary["AccountMFAEnabled"])
```

### 密码策略

```python
policy = iam.get_account_password_policy()["PasswordPolicy"]
print("最小长度:", policy["MinimumPasswordLength"])
print("要求符号:", policy["RequireSymbols"])
```

### CloudTrail 多区域

```python
ct = boto3.client("cloudtrail")
trails = ct.describe_trails()["trailList"]
for t in trails:
    print(t["Name"], "多区域:", t["IsMultiRegionTrail"])
```

### VPC 流日志

```python
ec2 = boto3.client("ec2")
vpcs = ec2.describe_vpcs()["Vpcs"]
flow_logs = ec2.describe_flow_logs()["FlowLogs"]
logged = {fl["ResourceId"] for fl in flow_logs}
for vpc in vpcs:
    print(vpc["VpcId"], "已记录" if vpc["VpcId"] in logged else "缺失")
```

## CIS 控制项快速参考

| CIS 控制项 | boto3 方法 | 检查内容 |
|-------------|-------------|-------|
| 1.4 root 密钥 | `iam.get_account_summary()` | `AccountAccessKeysPresent == 0` |
| 1.5 root MFA | `iam.get_account_summary()` | `AccountMFAEnabled == 1` |
| 2.1.1 S3 加密 | `s3.get_bucket_encryption()` | 无 ClientError |
| 3.1 CloudTrail | `ct.describe_trails()` | `IsMultiRegionTrail` |
| 5.1 VPC 流日志 | `ec2.describe_flow_logs()` | 所有 VPC 覆盖 |
| 5.4 默认 SG | `ec2.describe_security_groups()` | 无 0.0.0.0/0 规则 |

## Prowler CLI

```bash
prowler aws --compliance cis_5.0_aws --output-formats json,csv
prowler azure --compliance cis_4.0_azure
prowler gcp --compliance cis_4.0_gcp
```

### 参考资料

- boto3: https://boto3.amazonaws.com/v1/documentation/api/latest/
- CIS Benchmarks: https://www.cisecurity.org/benchmark/amazon_web_services
- Prowler: https://github.com/prowler-cloud/prowler

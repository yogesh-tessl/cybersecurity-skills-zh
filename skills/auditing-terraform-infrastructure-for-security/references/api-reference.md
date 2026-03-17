# API 参考：审计 Terraform 基础设施安全

## Checkov CLI

```bash
# 扫描目录
checkov -d ./terraform/ --framework terraform --output json

# 扫描计划文件
terraform plan -out=tfplan && terraform show -json tfplan > tfplan.json
checkov -f tfplan.json --framework terraform_plan

# 跳过特定检查
checkov -d ./terraform/ --skip-check CKV_AWS_145

# 列出所有检查
checkov --list --framework terraform | grep CKV_AWS
```

## tfsec CLI

```bash
# 以最低严重性扫描
tfsec ./terraform/ --minimum-severity HIGH --format json

# 生成 GitHub 用的 SARIF
tfsec ./terraform/ --format sarif > tfsec.sarif
```

## Checkov Python API

```python
from checkov.runner_registry import RunnerRegistry
from checkov.terraform.runner import Runner

runner = Runner()
report = runner.run(root_folder="./terraform/")
for check in report.failed_checks:
    print(check.check_id, check.resource, check.file_path)
```

## 常用 CKV 检查 ID

| 检查 ID | 描述 |
|----------|-------------|
| CKV_AWS_18 | S3 访问日志 |
| CKV_AWS_19 | S3 服务器端加密 |
| CKV_AWS_20 | S3 Block Public Access |
| CKV_AWS_24 | 安全组允许来自 0.0.0.0/0 的 SSH |
| CKV_AWS_1 | IAM 策略使用通配符操作 |
| CKV_AWS_145 | RDS 加密 |
| CKV_AWS_41 | Lambda 环境变量中的 Secrets |

## OPA/Conftest

```bash
# 对 Rego 策略评估计划
conftest test tfplan.json --policy ./policy/ --output json
```

```rego
package terraform.aws.s3
deny[msg] {
    resource := input.resource.aws_s3_bucket[name]
    not resource.server_side_encryption_configuration
    msg := sprintf("S3 存储桶 '%s' 缺少加密", [name])
}
```

### 参考资料

- Checkov: https://www.checkov.io/
- tfsec: https://aquasecurity.github.io/tfsec/
- Terrascan: https://runterrascan.io/
- Conftest: https://www.conftest.dev/

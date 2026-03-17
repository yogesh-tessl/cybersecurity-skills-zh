# API 参考：实施基础设施即代码安全扫描

## Checkov CLI

```bash
# 扫描 Terraform 目录
checkov -d /path/to/tf --framework terraform --output json
# 扫描特定文件
checkov -f main.tf
# 扫描 CloudFormation
checkov -d . --framework cloudformation
# 扫描 Kubernetes 清单
checkov -d . --framework kubernetes
# 跳过特定检查
checkov -d . --skip-check CKV_AWS_18,CKV_AWS_21
```

## tfsec CLI

```bash
# 扫描目录
tfsec /path/to/tf --format json
# 排除特定规则
tfsec . --exclude aws-s3-enable-bucket-logging
# 最低严重性
tfsec . --minimum-severity HIGH
```

## 常见 IaC 安全检查

| 检查 ID | 描述 | 严重性 |
|---------|------|--------|
| CKV_AWS_18 | S3 存储桶日志记录 | 中危 |
| CKV_AWS_19 | S3 存储桶加密 | 高危 |
| CKV_AWS_23 | 安全组对 0.0.0.0/0 开放 | 高危 |
| CKV_AWS_41 | RDS 加密 | 高危 |
| CKV_AWS_145 | KMS 密钥轮换 | 中危 |
| CKV_K8S_1 | Pod 特权容器 | 严重 |

## GitHub Actions 集成

```yaml
- uses: bridgecrewio/checkov-action@master
  with:
    directory: .
    framework: terraform
    output_format: sarif
    soft_fail: false
```

### 参考资料

- Checkov：https://www.checkov.io/
- tfsec：https://aquasecurity.github.io/tfsec/
- KICS：https://kics.io/
- Bridgecrew：https://www.bridgecrew.io/

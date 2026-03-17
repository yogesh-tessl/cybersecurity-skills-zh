# 工作流程参考：IaC 安全扫描

## IaC 扫描流水线

```
Terraform/IaC 代码变更
       │
       ▼
┌──────────────────┐
│ 创建 PR          │
└──────┬───────────┘
       │
       ├──────────────────────┐
       ▼                      ▼
┌──────────────┐    ┌──────────────┐
│ Checkov      │    │ tfsec        │
│（2500+ 条规则）│    │（Terraform）  │
└──────┬───────┘    └──────┬───────┘
       │                    │
       └──────────┬─────────┘
                  ▼
       ┌──────────────────┐
       │ SARIF 上传       │
       │ 至 GitHub        │
       └──────┬───────────┘
              │
              ▼
       ┌──────────────────┐
       │ 质量门禁          │
       │（HIGH+ 阻止合并） │
       └──────┬───────────┘
              │
    ┌─────────┴──────────┐
    ▼                    ▼
 通过                  失败
 允许执行             阻止合并
 terraform apply      + 需要修复
```

## Checkov 命令参考

| 命令 | 用途 |
|---------|---------|
| `checkov -d ./terraform/` | 扫描目录 |
| `checkov -f main.tf` | 扫描单个文件 |
| `checkov -f tfplan.json --framework terraform_plan` | 扫描 Terraform 计划 |
| `checkov --list` | 列出所有可用检查项 |
| `checkov -d . --check CKV_AWS_18` | 运行指定检查项 |
| `checkov -d . --skip-check CKV_AWS_145` | 跳过指定检查项 |
| `checkov -d . --bc-api-key KEY` | 上传至 Bridgecrew |
| `checkov -d . --create-baseline` | 创建基线文件 |
| `checkov -d . --baseline BASELINE` | 对照基线进行扫描 |
| `checkov -d . --external-checks-dir ./custom/` | 使用自定义检查项 |
| `checkov -d . --compact` | 紧凑输出格式 |
| `checkov -d . --output sarif` | 输出 SARIF 格式 |

## 各云提供商常见错误配置

### AWS Top 10 IaC 错误配置
1. S3 存储桶启用公共访问（CKV_AWS_18、CKV_AWS_20）
2. 安全组允许 0.0.0.0/0 入站（CKV_AWS_23）
3. RDS 实例未加密（CKV_AWS_16）
4. 未启用 CloudTrail（CKV_AWS_35）
5. EBS 卷未加密（CKV_AWS_3）
6. IAM 策略使用通配符操作（CKV_AWS_1）
7. ALB 未使用 HTTPS（CKV_AWS_2）
8. CloudWatch 日志未加密（CKV_AWS_24）
9. 未要求使用 IMDSv2（CKV_AWS_79）
10. 未启用 VPC 流日志（CKV_AWS_9）

### Kubernetes Top 错误配置
1. 容器以 root 身份运行（CKV_K8S_6）
2. 特权容器（CKV_K8S_16）
3. 无资源限制（CKV_K8S_11、CKV_K8S_13）
4. 无就绪/存活探针（CKV_K8S_9）
5. 启用 hostNetwork（CKV_K8S_19）

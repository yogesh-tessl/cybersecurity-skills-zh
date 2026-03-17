# API 参考：AWS Macie 数据分类 Agent

## 依赖

| 库 | 版本 | 用途 |
|----|------|------|
| boto3 | >=1.28 | 用于 Macie2 敏感数据发现的 AWS SDK |

## CLI 用法

```bash
python scripts/agent.py \
  --profile security-audit \
  --region us-east-1 \
  --output-dir /reports/ \
  --output macie_report.json
```

## 函数

### `get_macie_client(profile, region)`
使用可选命名 profile 创建 boto3 Macie2 客户端。

### `enable_macie(client) -> dict`
调用 `client.get_macie_session()` 检查状态，如未启用则调用 `client.enable_macie()`。

### `list_s3_buckets_summary(client) -> list`
调用 `client.describe_buckets()` 获取包含加密状态、公开访问权限和可分类对象数量的存储桶清单。

### `create_classification_job(client, bucket_names, job_name) -> dict`
调用 `client.create_classification_job(jobType="ONE_TIME", s3JobDefinition={...})` 执行定向敏感数据发现。

### `get_finding_statistics(client) -> dict`
调用 `client.get_finding_statistics(groupBy=...)` 获取按严重程度和类型分组的统计数据。

### `list_findings(client, severity, max_results) -> list`
调用 `client.list_findings()` 按严重程度筛选，再调用 `client.get_findings(findingIds=[...])` 获取详情。

### `generate_report(client) -> dict`
编排所有函数并汇总报告，包含公开存储桶识别结果。

## boto3 Macie2 使用的方法

| 方法 | 用途 |
|------|------|
| `enable_macie(status)` | 启用 Macie 服务 |
| `describe_buckets(criteria)` | S3 存储桶清单 |
| `create_classification_job(...)` | 启动发现任务 |
| `get_finding_statistics(groupBy)` | 发现结果聚合统计 |
| `list_findings(findingCriteria)` | 筛选发现结果 |
| `get_findings(findingIds)` | 获取发现结果详情 |

## 输出数据结构

```json
{
  "summary": {"total_buckets": 45, "public_buckets": 2, "high_findings": 12},
  "bucket_inventory": [{"name": "my-bucket", "public_access": "NOT_PUBLIC"}],
  "high_findings": [{"type": "SensitiveData:S3Object/Personal", "bucket": "data-lake"}]
}
```

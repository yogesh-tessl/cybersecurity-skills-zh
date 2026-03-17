# API 参考：使用 Forseti 执行 GCP 安全评估

## Google Cloud Security Command Center API

| 方法 | 描述 |
|--------|-------------|
| `SecurityCenterClient.list_findings(parent, filter)` | 按严重级别和状态列出活跃发现 |
| `SecurityCenterClient.list_sources(parent)` | 列出组织中的安全源 |
| `SecurityCenterClient.group_findings(parent, group_by)` | 按类别或严重级别对发现进行分组 |

## Cloud Asset Inventory API

| 方法 | 描述 |
|--------|-------------|
| `AssetServiceClient.search_all_iam_policies(scope, query)` | 跨组织搜索 IAM 策略 |
| `AssetServiceClient.search_all_resources(scope, asset_types)` | 按类型搜索资源 |
| `AssetServiceClient.export_assets(parent, output_config)` | 将资产清单导出到 BigQuery |

## Compute Engine API（防火墙）

| 方法 | 描述 |
|--------|-------------|
| `FirewallsClient.list(project)` | 列出所有 VPC 防火墙规则 |
| `FirewallsClient.get(project, firewall)` | 获取特定防火墙规则详情 |

## Cloud Storage API

| 方法 | 描述 |
|--------|-------------|
| `Client.list_buckets()` | 列出项目中的所有存储桶 |
| `Bucket.get_iam_policy()` | 获取存储桶的 IAM 策略 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `google-cloud-securitycenter` | >=1.23 | Security Command Center API 访问 |
| `google-cloud-asset` | >=3.19 | Cloud Asset Inventory 搜索 |
| `google-cloud-storage` | >=2.10 | 存储桶审计 |
| `google-cloud-compute` | >=1.14 | 防火墙规则枚举 |

## 参考资料

- Security Command Center API: https://cloud.google.com/security-command-center/docs/reference/rest
- Cloud Asset API: https://cloud.google.com/asset-inventory/docs/reference/rest
- CIS GCP Foundations Benchmark: https://www.cisecurity.org/benchmark/google_cloud_computing_platform
- ScoutSuite: https://github.com/nccgroup/ScoutSuite

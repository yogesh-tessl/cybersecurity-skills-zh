# API 参考：实施勒索软件备份策略

## API 端点

S3：list_buckets、get_bucket_versioning；AWS Backup：list_backup_plans；3-2-1 规则

## 安装

```bash
pip install boto3 subprocess
```

## 库

| 库 | 用途 |
|----|------|
| `boto3` | boto3 SDK/client |
| `subprocess` | subprocess SDK/client |

## 认证

| 方式 | Header |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式

```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```

## 恢复层级

| 层级 | 示例 | RPO | RTO | 备份频率 |
|------|------|-----|-----|---------|
| Tier 1（关键） | 域控制器、ERP、数据库 | 1 小时 | 4 小时 | 每小时增量，每日全量 |
| Tier 2（重要） | 文件服务器、邮件、Web 应用 | 4 小时 | 12 小时 | 每 4 小时增量，每日全量 |
| Tier 3（标准） | 开发环境、归档 | 24 小时 | 48 小时 | 每日增量，每周全量 |

## 3-2-1-1-0 架构

| 副本 | 存储类型 | 目的 |
|------|---------|------|
| 副本 1 | 本地存储（NAS/SAN） | 快速操作恢复 |
| 副本 2 | 不同介质（云/磁带） | 介质类型多样性 |
| 副本 3 | 异地（跨区域/物理磁带） | 地理隔离 |
| +1 | 不可变/气隙（Object Lock/Linux Hardened Repo） | 勒索软件保护 |
| +0 | 零恢复验证错误 | 可靠性保证 |

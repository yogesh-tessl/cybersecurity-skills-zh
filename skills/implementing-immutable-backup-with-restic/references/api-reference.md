# API 参考：使用 Restic 实施不可变备份

## 核心函数

| 函数 | 参数 | 返回值 |
|------|------|--------|
| `init_repository(repo_url, password, s3_config)` | 仓库 URL、密码、可选 S3 凭据 | 初始化结果字典 |
| `create_backup(repo_url, password, source_paths, tags, exclude)` | 仓库、密码、路径列表、可选标签/排除规则 | 快照摘要 |
| `verify_backup_integrity(repo_url, password, read_data)` | 仓库、密码、是否验证数据块 | 验证结果 |
| `list_snapshots(repo_url, password)` | 仓库、密码 | 带元数据的快照列表 |
| `apply_retention_policy(repo_url, password, keep_*)` | 仓库、密码、保留数量 | 清理结果 |
| `test_restore(repo_url, password, snapshot_id)` | 仓库、密码、要恢复的快照 | 恢复测试结果 |
| `get_repository_stats(repo_url, password)` | 仓库、密码 | 大小、去重比率、文件数量 |

## S3 Object Lock 配置

| 函数 | 参数 | 返回值 |
|------|------|--------|
| `configure_s3_object_lock(bucket, retention_days, mode)` | 桶名、天数、COMPLIANCE 或 GOVERNANCE | 配置结果 |

## 封装的 Restic 命令

| 命令 | 描述 |
|------|------|
| `restic init` | 初始化加密仓库 |
| `restic backup --json` | 创建带 JSON 进度的快照 |
| `restic check --read-data` | 完整完整性验证 |
| `restic snapshots --json` | 列出快照 |
| `restic forget --prune` | 应用保留策略并释放空间 |
| `restic restore` | 从快照中提取文件 |
| `restic stats --json` | 仓库大小统计 |

## CLI 用法

```bash
# 初始化仓库
python agent.py --repo s3:s3.amazonaws.com/my-backups --action init

# 带标签备份
python agent.py --repo s3:s3.amazonaws.com/my-backups --action backup \
  --source /var/lib/postgresql /etc --tags database config

# 完整管道：备份 + 验证 + 保留策略 + 恢复测试
python agent.py --repo s3:s3.amazonaws.com/my-backups --action full-pipeline \
  --source /srv/data --keep-daily 7 --keep-weekly 4
```

## 保留策略默认值

| 参数 | 默认值 | 描述 |
|------|--------|------|
| `keep-daily` | 7 | 保留 7 个每日快照 |
| `keep-weekly` | 4 | 保留 4 个每周快照 |
| `keep-monthly` | 12 | 保留 12 个每月快照 |
| `keep-yearly` | 2 | 保留 2 个每年快照 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 restic CLI 命令 |
| `hashlib` | 标准库 | 已恢复文件的 SHA-256 验证 |
| `tempfile` | 标准库 | 临时恢复目标目录 |
| `json` | 标准库 | 解析 restic JSON 输出 |

## 参考资料

- Restic 文档：https://restic.readthedocs.io/
- AWS S3 Object Lock：https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- resticpy Python 封装：https://mtlynch.github.io/resticpy/
- Veeam 3-2-1-1-0 策略：https://www.veeam.com/blog/321-backup-rule.html

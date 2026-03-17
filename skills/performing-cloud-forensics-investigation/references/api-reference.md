# API 参考：执行云取证调查

## AWS CloudTrail API（boto3）

| 方法 | 描述 |
|------|------|
| `cloudtrail.lookup_events(StartTime, EndTime)` | 按时间窗口查询管理事件 |
| `cloudtrail.get_trail_status(Name)` | 检查 Trail 是否正在记录日志 |
| `cloudtrail.describe_trails()` | 列出已配置的 CloudTrail Trail |

## AWS EC2 API（取证快照）

| 方法 | 描述 |
|------|------|
| `ec2.describe_instances(InstanceIds)` | 获取实例详情和 EBS 映射 |
| `ec2.create_snapshot(VolumeId, Description)` | 创建 EBS 卷的取证快照 |
| `ec2.copy_snapshot(SourceSnapshotId, SourceRegion)` | 跨区域复制快照以保全证据 |
| `ec2.describe_snapshots(SnapshotIds)` | 检查快照完成状态 |

## AWS IAM API

| 方法 | 描述 |
|------|------|
| `iam.list_access_keys(UserName)` | 列出调查目标的访问密钥 |
| `iam.get_access_key_last_used(AccessKeyId)` | 确定密钥的最后使用时间 |
| `iam.list_attached_user_policies(UserName)` | 列出附加到用户的策略 |

## AWS S3 API（日志收集）

| 方法 | 描述 |
|------|------|
| `s3.list_objects_v2(Bucket, Prefix)` | 列出 S3 中的 CloudTrail 日志文件 |
| `s3.get_object(Bucket, Key)` | 下载特定日志文件 |

## 关键库

- **boto3**（`pip install boto3`）：用于 CloudTrail、EC2、IAM 和 S3 API 的 AWS SDK
- **botocore**：AWS API 错误的异常处理
- **json**（标准库）：解析 CloudTrail 事件 JSON 载荷

## 配置

| 变量 | 描述 |
|------|------|
| `AWS_PROFILE` | 具有取证调查权限的 AWS CLI 配置文件 |
| `AWS_DEFAULT_REGION` | API 调用的默认区域 |
| CloudTrail S3 存储桶 | 包含 CloudTrail 日志存档的存储桶 |

## 所需 IAM 权限

| 权限 | 用途 |
|------|------|
| `cloudtrail:LookupEvents` | 查询 CloudTrail 事件 |
| `ec2:DescribeInstances` | 识别要快照的卷 |
| `ec2:CreateSnapshot` | 创建取证磁盘快照 |
| `iam:List*` | 枚举 IAM 配置 |
| `s3:GetObject` | 下载已归档的 CloudTrail 日志 |

## 参考资料

- AWS CloudTrail API: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/
- AWS 安全事件响应指南: https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/
- SANS 云取证: https://www.sans.org/white-papers/cloud-forensics/

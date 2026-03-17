# API 参考：云事件响应 Agent

## 概述

自动化 AWS 云事件响应：禁用受攻陷的访问密钥、附加全拒绝策略、隔离 EC2 实例、采集 EBS 快照用于取证，并查询 CloudTrail 构建攻击者活动时间线。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | HTTP API 调用 |
| AWS CLI | >=2.0 | AWS 服务交互（subprocess） |

## CLI 用法

```bash
python agent.py --incident-id INC-2025-001 --username compromised-user \
  --access-key-id AKIA... --instance-id i-0abc123 --output report.json
```

## 参数

| 参数 | 必填 | 说明 |
|------|------|------|
| `--incident-id` | 是 | 事件工单标识符 |
| `--username` | 是 | 受攻陷的 IAM 用户名 |
| `--access-key-id` | 否 | 要禁用的访问密钥 ID |
| `--instance-id` | 否 | 要隔离的 EC2 实例 ID |
| `--forensic-sg` | 否 | 取证隔离安全组 ID |
| `--output` | 否 | 输出报告文件路径 |

## 关键函数

### `aws_disable_access_key(username, access_key_id)`
通过 `aws iam update-access-key` 将受攻陷 IAM 访问密钥状态设为 Inactive 以禁用该密钥。

### `aws_attach_deny_all(username)`
附加 `AWSDenyAll` 托管策略以阻断受攻陷用户的所有 API 调用。

### `aws_isolate_ec2(instance_id, forensic_sg)`
将 EC2 实例的安全组变更为拒绝所有流量的取证隔离安全组。

### `aws_snapshot_ebs(instance_id)`
对受攻陷实例挂载的所有 EBS 卷创建取证快照。

### `aws_query_cloudtrail(username, hours_back)`
查询 CloudTrail 中受攻陷身份发起的所有 API 事件，解析源 IP、User-Agent 和相关资源。

### `aws_list_attacker_resources(username, events)`
从 CloudTrail 事件中过滤资源创建操作（Create*、Run*、Put*、Attach*）。

### `aws_check_all_regions_instances()`
扫描所有 AWS 区域的运行中 EC2 实例以检测挖矿部署。

## 使用的 AWS CLI 命令

| 命令 | 用途 |
|------|------|
| `aws iam update-access-key` | 禁用访问密钥 |
| `aws iam attach-user-policy` | 附加全拒绝策略 |
| `aws ec2 modify-instance-attribute` | 变更安全组 |
| `aws ec2 create-snapshot` | 采集 EBS 卷快照 |
| `aws cloudtrail lookup-events` | 查询 API 审计跟踪 |
| `aws ec2 describe-regions` | 列出所有区域 |

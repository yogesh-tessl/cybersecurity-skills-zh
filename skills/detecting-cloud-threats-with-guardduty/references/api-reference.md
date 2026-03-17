# Amazon GuardDuty API 参考

## GuardDuty CLI - 核心操作

```bash
# 启用 GuardDuty
aws guardduty create-detector --enable \
  --finding-publishing-frequency FIFTEEN_MINUTES \
  --data-sources '{"S3Logs":{"Enable":true},"Kubernetes":{"AuditLogs":{"Enable":true}}}'

# 获取检测器 ID
aws guardduty list-detectors --query 'DetectorIds[0]' --output text

# 获取检测器状态
aws guardduty get-detector --detector-id $DETECTOR_ID

# 启用 Runtime Monitoring
aws guardduty update-detector --detector-id $DETECTOR_ID \
  --features '[{"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[{"Name":"ECS_FARGATE_AGENT_MANAGEMENT","Status":"ENABLED"}]}]'
```

## 发现管理

```bash
# 按严重级别列出发现
aws guardduty list-findings --detector-id $DET \
  --finding-criteria '{"Criterion":{"severity":{"Gte":7}}}' \
  --sort-criteria '{"AttributeName":"severity","OrderBy":"DESC"}'

# 获取发现详情
aws guardduty get-findings --detector-id $DET --finding-ids id1 id2

# 归档发现
aws guardduty archive-findings --detector-id $DET --finding-ids id1

# 创建抑制过滤器
aws guardduty create-filter --detector-id $DET \
  --name "SuppressDevVPC" --action ARCHIVE \
  --finding-criteria '{"Criterion":{"resource.instanceDetails.networkInterfaces.subnetId":{"Eq":["subnet-dev"]}}}'
```

## GuardDuty 发现严重级别

| 范围 | 级别 | 处置措施 |
|------|------|---------|
| 7.0 - 8.9 | 高（HIGH） | 立即调查 |
| 4.0 - 6.9 | 中（MEDIUM） | 24 小时内调查 |
| 1.0 - 3.9 | 低（LOW） | 在工作时间内审查 |

## 主要发现类型前缀

| 前缀 | 来源 |
|------|------|
| `Recon:` | 侦察活动 |
| `UnauthorizedAccess:` | 凭据或访问滥用 |
| `CryptoCurrency:` | 挖矿活动 |
| `Trojan:` | 恶意软件通信 |
| `Impact:` | 资源滥用 |
| `Exfiltration:` | 数据窃取 |
| `Persistence:` | 后门/持久化 |

## GuardDuty 的 EventBridge 规则

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  "detail": {
    "severity": [{"numeric": [">=", 7]}]
  }
}
```

## 威胁情报集

```bash
aws guardduty create-threat-intel-set --detector-id $DET \
  --name "CustomBadIPs" --format TXT \
  --location s3://bucket/threat-ips.txt --activate
```

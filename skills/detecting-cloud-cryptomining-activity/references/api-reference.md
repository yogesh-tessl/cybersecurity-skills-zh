# 云加密货币挖矿检测 API 参考

## GuardDuty - 加密货币发现类型

| 发现类型 | 信号说明 |
|---------|---------|
| `CryptoCurrency:EC2/BitcoinTool.B!DNS` | EC2 查询加密货币域名 |
| `CryptoCurrency:EC2/BitcoinTool.B` | EC2 与挖矿池通信 |
| `CryptoCurrency:Runtime/BitcoinTool.B!DNS` | 容器 DNS 请求挖矿域名 |
| `CryptoCurrency:Runtime/BitcoinTool.B` | 容器网络连接到挖矿池 |
| `Impact:EC2/BitcoinDomainRequest.Reputation` | 访问已知挖矿域名 |

## GuardDuty CLI

```bash
# 获取检测器 ID
aws guardduty list-detectors --query 'DetectorIds[0]' --output text

# 列出加密货币相关发现
aws guardduty list-findings --detector-id $DET \
  --finding-criteria '{"Criterion":{"type":{"Eq":["CryptoCurrency:EC2/BitcoinTool.B!DNS"]}}}'

# 获取发现详情
aws guardduty get-findings --detector-id $DET --finding-ids id1 id2
```

## AWS Cost Anomaly Detection

```bash
# 创建成本异常监控器
aws ce create-anomaly-monitor --anomaly-monitor '{
  "MonitorName": "EC2CostSpike",
  "MonitorType": "DIMENSIONAL",
  "MonitorDimension": "SERVICE"
}'

# 创建告警订阅
aws ce create-anomaly-subscription --anomaly-subscription '{
  "SubscriptionName": "CryptoAlert",
  "MonitorArnList": ["arn:aws:ce::123456789012:anomalymonitor/monitor-id"],
  "Subscribers": [{"Address": "soc@company.com", "Type": "EMAIL"}],
  "Threshold": 100.0,
  "Frequency": "IMMEDIATE"
}'
```

## 已知挖矿池端口

```
3333   - Stratum 协议（常见）
4444   - 挖矿代理
5555   - 门罗币（XMR）
7777   - 山寨币挖矿
8888   - 多矿池
9999   - 挖矿代理
14444  - XMRig 默认端口
45700  - MoneroOcean
```

## VPC 流日志查询（CloudWatch Insights）

```
fields @timestamp, srcaddr, dstaddr, dstport, action
| filter dstport in [3333, 4444, 5555, 7777, 14444, 45700]
| sort @timestamp desc
| limit 50
```

## EC2 实例修复

```bash
# 终止挖矿实例
aws ec2 terminate-instances --instance-ids i-0123456789abcdef0

# 撤销安全组中挖矿端口的入站规则
aws ec2 revoke-security-group-ingress --group-id sg-xxx \
  --protocol tcp --port 3333 --cidr 0.0.0.0/0
```

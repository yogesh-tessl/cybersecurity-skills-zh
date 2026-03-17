# 云中加密货币挖矿检测 API 参考

## 检测信号类别

| 信号 | 来源 | 指标 |
|------|------|------|
| 成本激增 | AWS Cost Explorer | EC2/GPU 成本突然上升 |
| 高 CPU | CloudWatch | 持续 >95% CPU 利用率 |
| 挖矿端口 | VPC Flow Logs | 端口 3333、4444、14444 上的流量 |
| DNS 查询 | GuardDuty / Route53 | 挖矿池域名查询 |
| 进程 | Runtime Monitoring | xmrig、ccminer、ethminer |

## GuardDuty 加密货币发现

```bash
# 列出加密货币相关发现
aws guardduty list-findings --detector-id $DET \
  --finding-criteria '{"Criterion":{"type":{"Eq":["CryptoCurrency:EC2/BitcoinTool.B!DNS","CryptoCurrency:Runtime/BitcoinTool.B"]}}}'
```

## CloudWatch CPU 告警

```bash
aws cloudwatch put-metric-alarm \
  --alarm-name "HighCPU-Mining" \
  --metric-name CPUUtilization \
  --namespace AWS/EC2 \
  --statistic Average \
  --period 300 --threshold 95 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 6 \
  --alarm-actions arn:aws:sns:us-east-1:123456:SOCAlerts
```

## AWS Cost Anomaly Detection

```bash
# 创建监控器
aws ce create-anomaly-monitor --anomaly-monitor '{
  "MonitorName": "EC2CostSpike", "MonitorType": "DIMENSIONAL",
  "MonitorDimension": "SERVICE"
}'

# 查询异常
aws ce get-anomalies --date-interval '{"StartDate":"2024-01-01","EndDate":"2024-01-31"}'
```

## VPC 流日志挖矿端口查询

```
fields @timestamp, srcaddr, dstaddr, dstport, bytes
| filter dstport in [3333, 4444, 5555, 14444, 45700]
| stats sum(bytes) as total_bytes by srcaddr, dstaddr, dstport
| sort total_bytes desc
```

## 已知挖矿池域名

```
pool.minexmr.com, xmr.pool.minergate.com, monerohash.com,
xmrpool.eu, supportxmr.com, pool.hashvault.pro,
gulf.moneroocean.stream, rx.unmineable.com
```

## 实例修复

```bash
# 终止挖矿实例
aws ec2 terminate-instances --instance-ids i-0123456789abcdef0

# 通过安全组隔离
aws ec2 modify-instance-attribute --instance-id i-xxx --groups sg-isolation

# 终止前创建取证快照
aws ec2 create-snapshot --volume-id vol-xxx --description "Mining forensics"
```

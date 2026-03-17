# API 参考：实施云工作负载保护

## AWS SSM Run Command（boto3）

```python
import boto3
ssm = boto3.client("ssm")

# 在实例上执行命令
resp = ssm.send_command(
    InstanceIds=["i-abc123"],
    DocumentName="AWS-RunShellScript",
    Parameters={"commands": ["ps aux"]},
    TimeoutSeconds=60,
)
command_id = resp["Command"]["CommandId"]

# 获取输出
output = ssm.get_command_invocation(
    CommandId=command_id, InstanceId="i-abc123"
)
print(output["StandardOutputContent"])
```

## CloudWatch CPU 监控

```python
cw = boto3.client("cloudwatch")
resp = cw.get_metric_statistics(
    Namespace="AWS/EC2", MetricName="CPUUtilization",
    Dimensions=[{"Name": "InstanceId", "Value": "i-abc123"}],
    StartTime=start, EndTime=end, Period=300,
    Statistics=["Average"],
)
```

## 关键检测命令

| 威胁类型 | 命令 |
|---------|------|
| 加密货币挖矿程序 | `ps aux \| grep -iE 'xmrig\|minerd'` |
| 反向 Shell | `ss -tlnp \| grep ESTAB` |
| 文件完整性 | `rpm -Va \| grep '^..5'` |
| 未授权二进制文件 | `find /tmp -executable -type f` |
| Cron 持久化 | `crontab -l; ls /etc/cron.d/` |

## GuardDuty 集成

```python
gd = boto3.client("guardduty")
findings = gd.list_findings(DetectorId="detector-id")
for fid in findings["FindingIds"]:
    detail = gd.get_findings(DetectorId="detector-id", FindingIds=[fid])
    print(detail["Findings"][0]["Type"])
```

### 参考资料

- SSM Run Command: https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html
- CloudWatch: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/cloudwatch.html
- GuardDuty: https://docs.aws.amazon.com/guardduty/latest/ug/

# API 参考：实施安全混沌工程

## 实验模式

```python
def run_experiment(setup_fn, verify_fn, rollback_fn, timeout=300):
    try:
        setup_fn()       # 引入故障
        result = verify_fn(timeout)  # 检查检测能力
    finally:
        rollback_fn()    # 始终恢复
    return result
```

## AWS boto3（混沌动作）

```python
import boto3

# 开放安全组
ec2 = boto3.client("ec2")
ec2.authorize_security_group_ingress(GroupId="sg-xxx",
    IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0")
# 回滚
ec2.revoke_security_group_ingress(...)

# 停止 CloudTrail
ct = boto3.client("cloudtrail")
ct.stop_logging(Name="main-trail")
ct.start_logging(Name="main-trail")  # 回滚

# 检查 Config 合规性
config = boto3.client("config")
config.get_compliance_details_by_config_rule(
    ConfigRuleName="restricted-ssh",
    ComplianceTypes=["NON_COMPLIANT"])
```

## 实验目录

| 实验 | 检测目标 | SLA |
|------|---------|-----|
| 开放安全组 0.0.0.0/0 | AWS Config 规则 | < 5 分钟 |
| 创建管理员用户 | GuardDuty | < 15 分钟 |
| 停止 CloudTrail | CloudWatch 告警 | < 5 分钟 |
| 公开 S3 存储桶 | Config / Macie | < 10 分钟 |

### 参考资料

- AWS Config Rules: https://docs.aws.amazon.com/config/latest/developerguide/
- GuardDuty: https://docs.aws.amazon.com/guardduty/
- 安全混沌工程书籍: https://www.oreilly.com/library/view/security-chaos-engineering/

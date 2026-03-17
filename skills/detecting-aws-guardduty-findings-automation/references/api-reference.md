# AWS GuardDuty 发现自动化 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| boto3 | `pip install boto3` | GuardDuty API 的 AWS SDK |

## 关键 boto3 GuardDuty 方法

| 方法 | 描述 |
|------|------|
| `list_detectors()` | 列出 GuardDuty 检测器 ID |
| `get_detector(DetectorId=)` | 获取检测器配置 |
| `list_findings(DetectorId=, FindingCriteria=)` | 查询发现 ID |
| `get_findings(DetectorId=, FindingIds=[])` | 获取发现详情 |
| `get_findings_statistics(DetectorId=)` | 按严重性统计发现数量 |
| `archive_findings(DetectorId=, FindingIds=[])` | 归档已处理的发现 |
| `list_members(DetectorId=)` | 列出成员账户（多账户） |
| `create_sample_findings(DetectorId=)` | 生成测试用样本发现 |

## 发现严重性级别

| 范围 | 级别 | 描述 |
|------|------|------|
| 7.0-8.9 | 高 | 资源受损，活跃威胁 |
| 4.0-6.9 | 中 | 可疑活动，潜在威胁 |
| 1.0-3.9 | 低 | 尝试性可疑活动 |

## GuardDuty 发现类型

| 类型前缀 | 类别 |
|----------|------|
| `Recon:` | 侦察活动 |
| `UnauthorizedAccess:` | 未授权访问尝试 |
| `CryptoCurrency:` | 加密货币挖矿活动 |
| `Trojan:` | 恶意软件通信 |
| `Stealth:` | 日志/监控规避 |
| `Policy:` | 策略违规 |
| `Persistence:` | 持久化机制 |

## GuardDuty 保护功能

| 功能 | 描述 |
|------|------|
| S3_DATA_EVENTS | S3 数据平面监控 |
| EKS_AUDIT_LOGS | EKS 控制平面监控 |
| EBS_MALWARE_PROTECTION | EBS 卷恶意软件扫描 |
| RDS_LOGIN_EVENTS | RDS 登录活动监控 |
| LAMBDA_NETWORK_LOGS | Lambda 函数网络监控 |
| RUNTIME_MONITORING | EC2/ECS/EKS 运行时威胁检测 |

## FindingCriteria 过滤器

```python
criteria = {
    "Criterion": {
        "severity": {"Gte": 7.0},
        "service.archived": {"Eq": ["false"]},
        "type": {"Eq": ["UnauthorizedAccess:EC2/SSHBruteForce"]},
    }
}
```

## 外部参考资料

- [GuardDuty API Reference](https://docs.aws.amazon.com/guardduty/latest/APIReference/)
- [GuardDuty Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)
- [GuardDuty Multi-Account](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_accounts.html)

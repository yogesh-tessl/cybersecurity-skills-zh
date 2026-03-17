# API 参考：SOC 升级矩阵

## 优先级层级
| 层级 | 响应 SLA | 更新 SLA | 解决 SLA |
|------|-------------|------------|----------------|
| P1 关键 | 15 分钟 | 1 小时 | 4 小时 |
| P2 高 | 30 分钟 | 2 小时 | 8 小时 |
| P3 中 | 1 小时 | 4 小时 | 24 小时 |
| P4 低 | 4 小时 | 8 小时 | 72 小时 |

## 告警类别
| 类别 | 默认优先级 | 自动升级触发条件 |
|----------|-----------------|----------------------|
| 恶意软件 | P2 | ransomware, wiper, apt |
| 钓鱼（Phishing） | P3 | executive_target, credential_harvested |
| 未授权访问 | P2 | admin_account, domain_controller |
| 数据外泄 | P1 | pii, financial, classified |
| 内部威胁 | P2 | privileged_user, data_staging |

## 升级链
```
P1: SOC Analyst → SOC Lead → IR Manager → CISO
P2: SOC Analyst → SOC Lead → IR Manager
P3: SOC Analyst → SOC Lead
P4: SOC Analyst
```

## 通知渠道
| 层级 | 渠道 |
|------|----------|
| P1 | Slack #critical-alerts, PagerDuty, Email CISO, SMS |
| P2 | Slack #soc-alerts, PagerDuty, Email IR Manager |
| P3 | Slack #soc-alerts, Email SOC Lead |
| P4 | Slack #soc-triage |

## PagerDuty 事件 API
```
POST https://events.pagerduty.com/v2/enqueue
{
  "routing_key": "SERVICE_KEY",
  "event_action": "trigger",
  "payload": {
    "summary": "P1 Alert: Data exfiltration detected",
    "severity": "critical",
    "source": "SOC SIEM"
  }
}
```

## Slack Webhook 通知
```
POST https://hooks.slack.com/services/T.../B.../xxx
{
  "channel": "#critical-alerts",
  "text": "P1 Incident: ..."
}
```

## 自动升级规则
| 条件 | 动作 |
|-----------|--------|
| 响应 SLA 超时 | 升级至链中下一级 |
| >= 3 个关联告警 | 优先级提升 1 级 |
| 影响 VIP 用户 | 自动升级至 P1 |
| 关键资产受影响 | 优先级提升 1 级 |

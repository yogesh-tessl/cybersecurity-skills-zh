# DMARC 策略执行推广模板

## 发件来源清单
| 来源 | 类型 | SPF 配置 | DKIM 配置 | 状态 |
|---|---|---|---|---|
| Exchange Online | 主邮件 | include:spf.protection.outlook.com | selector1/selector2 | |
| SendGrid | 事务邮件 | include:sendgrid.net | sg._domainkey | |
| Mailchimp | 营销邮件 | include:servers.mcsv.net | k1._domainkey | |
| Salesforce | CRM | include:_spf.salesforce.com | salesforce._domainkey | |

## DMARC 推广计划
| 周次 | 阶段 | DNS 记录变更 | 监控 |
|---|---|---|---|
| 1-2 | 发现 | （暂无 DMARC） | 审计发件来源 |
| 3-4 | SPF/DKIM | （配置认证） | 测试出站认证 |
| 5-6 | 监控 | p=none; rua=... | 每日报告审查 |
| 7-8 | 隔离 10% | p=quarantine; pct=10 | 检查误报 |
| 9-10 | 隔离 50% | p=quarantine; pct=50 | 验证稳定性 |
| 11-12 | 隔离 100% | p=quarantine; pct=100 | 确认全部通过 |
| 13-14 | 拒绝 10% | p=reject; pct=10 | 监控拒绝情况 |
| 15-16 | 拒绝 50% | p=reject; pct=50 | 接近全面执行 |
| 17-20 | 拒绝 100% | p=reject | 全面执行 |

## 紧急回滚程序
- [ ] 将 pct 降至上一个稳定值，或
- [ ] 将策略回退到上一级别（reject→quarantine 或 quarantine→none）
- [ ] 在 DMARC 报告中调查失败来源
- [ ] 修复认证问题
- [ ] 确认后继续推广

## 签字确认
| 里程碑 | 审批人 | 日期 |
|---|---|---|
| SPF/DKIM 已配置 | | |
| p=none 已部署 | | |
| p=quarantine 100% | | |
| p=reject 100% | | |

# 邮件身份验证实施模板

## 域名信息
- **域名**：[example.com]
- **DNS 提供商**：[Cloudflare / Route53 / GoDaddy]
- **邮件平台**：[Google Workspace / Microsoft 365 / Postfix]
- **实施日期**：[YYYY-MM-DD]

## 当前状态评估
| 检查项 | 状态 | 记录 |
|---|---|---|
| SPF | 已存在/缺失 | |
| DKIM | 已存在/缺失 | |
| DMARC | 已存在/缺失 | |

## 授权邮件发送方清单
| 服务 | 用途 | SPF 包含 | DKIM 选择器 |
|---|---|---|---|
| 主 MTA | 员工邮件 | | |
| Google Workspace | 员工邮件 | `_spf.google.com` | `google` |
| Microsoft 365 | 员工邮件 | `spf.protection.outlook.com` | `selector1`、`selector2` |
| SendGrid | 事务邮件 | `sendgrid.net` | `s1`、`s2` |
| Mailchimp | 营销邮件 | `servers.mcsv.net` | `k1` |
| Amazon SES | 通知邮件 | `amazonses.com` | 自定义 |
| Salesforce | CRM 邮件 | `_spf.salesforce.com` | 自定义 |

## SPF 记录设计
```
v=spf1 [机制] [限定符]
```

### DNS 查询配额（最多10次）
| # | 机制 | 查询次数 |
|---|---|---|
| 1 | | |
| 2 | | |
| 合计 | | /10 |

## DKIM 配置
| 选择器 | 密钥长度 | 服务 | DNS 记录 |
|---|---|---|---|
| | 2048位 | | |

## DMARC 推进计划
| 阶段 | 策略 | pct | 持续时间 | 开始日期 |
|---|---|---|---|---|
| 1 - 监控 | none | 100 | 4周 | |
| 2 - 小量隔离 | quarantine | 10 | 2周 | |
| 3 - 中量隔离 | quarantine | 50 | 2周 | |
| 4 - 全量隔离 | quarantine | 100 | 2周 | |
| 5 - 小量拒绝 | reject | 10 | 2周 | |
| 6 - 中量拒绝 | reject | 50 | 2周 | |
| 7 - 全量拒绝 | reject | 100 | 持续 | |

## DMARC 报告监控
- **聚合报告（rua）**：`mailto:dmarc-aggregate@[域名]`
- **取证报告（ruf）**：`mailto:dmarc-forensic@[域名]`
- **分析工具**：[dmarcian / Valimail / Postmark]
- **审核频率**：推进期间每周，强制执行后每月

## 验证检查清单
- [ ] SPF 记录在 mxtoolbox.com/spf.aspx 验证通过
- [ ] SPF DNS 查询次数在10次以内
- [ ] DKIM 密钥至少为 2048位
- [ ] DKIM 签名在测试邮件中已验证
- [ ] DMARC 记录在 mxtoolbox.com/dmarc.aspx 验证通过
- [ ] 聚合报告已接收到数据
- [ ] 所有合法发件方均通过身份验证
- [ ] 隔离/拒绝中无误报

## 回滚计划
若身份验证导致投递问题：
1. 将 DMARC 策略改回 `p=none`
2. 在聚合报告中调查失败来源
3. 为合法失败发件方更新 SPF/DKIM
4. 以较低 pct 重新开始强制推进

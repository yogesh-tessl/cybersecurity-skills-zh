# 工作流程：实施 DMARC、DKIM 和 SPF 邮件安全

## 工作流程 1：DMARC 分阶段部署

```
阶段 1：发现（第 1-2 周）
  |
  +-- 盘点所有发送邮件的服务
  +-- 识别合法来源（营销、事务性邮件、内部邮件）
  +-- 审计当前的 SPF/DKIM/DMARC 记录
  |
阶段 2：SPF 配置（第 2-4 周）
  |
  +-- 创建包含所有授权发件人的 SPF 记录
  +-- 初始使用 ~all（软失败）进行监控
  +-- 使用邮件验证工具进行测试
  |
阶段 3：DKIM 配置（第 3-5 周）
  |
  +-- 为每个发送服务生成 2048 位 RSA 密钥对
  +-- 在 MTA/邮件服务上配置 DKIM 签名
  +-- 在 DNS 中发布公钥
  +-- 通过测试邮件验证签名
  |
阶段 4：DMARC 监控（第 5-8 周）
  |
  +-- 以 p=none 部署 DMARC
  +-- 设置聚合报告（rua）的处理机制
  +-- 监控 4 周以上
  +-- 识别并修复失败的合法来源
  |
阶段 5：DMARC 隔离（第 9-12 周）
  |
  +-- 将策略调整为 pct=10 的 p=quarantine
  +-- 逐步将 pct 提升至 100
  +-- 监控误报情况
  |
阶段 6：DMARC 拒绝（第 13 周起）
  |
  +-- 将策略调整为 pct=10 的 p=reject
  +-- 逐步提升至 pct=100
  +-- 持续监控和维护
```

## 工作流程 2：SPF 记录构建

```
起点：列出所有邮件发送来源
  |
  v
[内部邮件服务器] --> ip4:x.x.x.x/y
  |
  v
[云端邮件（Google/M365）] --> include:_spf.google.com / include:spf.protection.outlook.com
  |
  v
[营销邮件（Mailchimp、SendGrid）] --> include:servers.mcsv.net / include:sendgrid.net
  |
  v
[事务性邮件（SES、Postmark）] --> include:amazonses.com / include:spf.mtasv.net
  |
  v
[CRM（Salesforce、HubSpot）] --> include:_spf.salesforce.com / include:hubs.hubspot.com
  |
  v
[合并所有机制，确保 DNS 查询次数 < 10 次]
  |
  v
[添加限定符：~all（监控）或 -all（执行）]
  |
  v
[在域名根部发布 TXT 记录]
  |
  v
[验证：mxtoolbox.com/spf.aspx]
```

## 工作流程 3：DMARC 报告分析

```
每日收到 DMARC 聚合报告（XML 格式）
  |
  v
[使用 process.py 解析 XML 报告]
  |
  v
[分类处理结果]
  |
  +-- 通过（SPF + DKIM 均对齐）--> 无需操作
  |
  +-- 失败（未授权发件人）
  |     |
  |     +-- 已知服务未在 SPF 中列出？ --> 更新 SPF 记录
  |     +-- 已知服务缺少 DKIM？ --> 配置 DKIM 签名
  |     +-- 未知/可疑发件人 --> 疑似邮件伪造
  |           |
  |           +-- 记录来源 IP
  |           +-- 添加至威胁情报
  |           +-- 无需修改 SPF/DKIM（DMARC 正常运作）
  |
  +-- 部分通过（仅 SPF 或仅 DKIM）
        |
        +-- 修复失败的认证机制
        +-- 检查转发/邮件列表问题（考虑使用 ARC）
```

## 工作流程 4：日常运维

```
每月：
  - 审查 DMARC 聚合报告，识别新的未授权来源
  - 验证所有第三方发件人仍为已授权状态
  - 检查 SPF 记录是否在 10 次 DNS 查询限制内

每季度：
  - 轮换 DKIM 密钥（更新 selector）
  - 审查并更新授权发件人清单
  - 使用外部验证工具测试认证配置

每年：
  - 对邮件认证配置进行全面审计
  - 审查 DMARC 策略严格程度
  - 更新相关文档
```

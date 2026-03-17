# 标准与参考 - DMARC、DKIM 和 SPF 邮件安全

## RFC 标准
- **RFC 7208（SPF）**：发件人策略框架 - 通过 DNS 授权发件主机
- **RFC 6376（DKIM）**：域名密钥识别邮件签名
- **RFC 7489（DMARC）**：基于域名的邮件认证、报告和一致性
- **RFC 8301**：DKIM 密码算法和密钥使用更新（强制要求最低 RSA 2048 位）
- **RFC 8616**：国际化邮件的邮件认证
- **RFC 8617（ARC）**：认证接收链 - 在转发过程中保留认证
- **RFC 7960**：DMARC 与间接邮件流之间的互操作性问题
- **RFC 6591**：使用 ARF 进行认证失败报告
- **RFC 8601**：Authentication-Results 头部字段

## NIST 指南
- **NIST SP 800-177 Rev.1**：可信电子邮件 - 全面的邮件安全部署指南
  - 第 4.3 节：发件人策略框架
  - 第 4.4 节：DKIM
  - 第 4.5 节：DMARC
- **NIST SP 800-45 Ver.2**：电子邮件安全指南

## 政府授权
- **BOD 18-01（CISA/DHS）**：约束性操作指令，要求所有联邦机构实施 DMARC p=reject
- **英国 NCSC Mail Check**：强制要求政府域名实施 DMARC
- **澳大利亚 ASD 基本八项**：DMARC 被列为缓解策略

## MITRE ATT&CK
- **T1566**：钓鱼（所有子技术）
- **T1586.002**：攻陷账户：邮件账户
- **T1585.002**：建立账户：邮件账户

## 行业最佳实践
- **M3AAWG DMARC 培训系列**：消息反滥用工作组部署指南
- **DMARC.org 实施指南**：分步部署方法
- **Google 邮件认证要求（2024 年）**：大量发件人必须配置 SPF、DKIM 和 DMARC

## SPF 语法参考

| 机制 | 描述 | 示例 |
|---|---|---|
| `ip4:` | IPv4 地址/范围 | `ip4:192.168.1.0/24` |
| `ip6:` | IPv6 地址/范围 | `ip6:2001:db8::/32` |
| `include:` | 包含域名 SPF | `include:_spf.google.com` |
| `a` | 域名 A 记录 IP | `a:mail.example.com` |
| `mx` | 域名 MX 记录 IP | `mx` |
| `redirect=` | 使用另一域名的 SPF | `redirect=_spf.example.com` |
| `-all` | 硬失败 | 拒绝未授权 |
| `~all` | 软失败 | 标记但投递 |
| `?all` | 中立 | 不作断言 |

## DMARC 标签参考

| 标签 | 必须 | 描述 | 取值 |
|---|---|---|---|
| `v` | 是 | 版本 | `DMARC1` |
| `p` | 是 | 策略 | `none`、`quarantine`、`reject` |
| `rua` | 否 | 聚合报告 URI | `mailto:reports@example.com` |
| `ruf` | 否 | 取证报告 URI | `mailto:forensic@example.com` |
| `pct` | 否 | 消息百分比 | `0-100`（默认 100） |
| `sp` | 否 | 子域策略 | `none`、`quarantine`、`reject` |
| `adkim` | 否 | DKIM 对齐方式 | `r`（宽松）、`s`（严格） |
| `aspf` | 否 | SPF 对齐方式 | `r`（宽松）、`s`（严格） |
| `fo` | 否 | 失败报告 | `0`、`1`、`d`、`s` |

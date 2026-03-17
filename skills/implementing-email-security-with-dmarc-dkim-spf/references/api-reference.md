# API 参考：电子邮件安全（SPF/DKIM/DMARC）

## dnspython TXT 查询
```python
import dns.resolver
answers = dns.resolver.resolve("example.com", "TXT")
for rdata in answers:
    txt = b"".join(rdata.strings).decode("utf-8")
```

## SPF 记录格式
```
v=spf1 [mechanisms] [qualifier]all
```
| 机制 | 示例 | 描述 |
|------|------|------|
| `include:` | `include:_spf.google.com` | 包含其他 SPF 记录 |
| `ip4:` | `ip4:203.0.113.0/24` | 允许 IPv4 地址段 |
| `ip6:` | `ip6:2001:db8::/32` | 允许 IPv6 地址段 |
| `a:` | `a:mail.example.com` | 允许 A 记录 IP |
| `mx:` | `mx:example.com` | 允许 MX 记录 IP |
| `redirect=` | `redirect=_spf.example.com` | 重定向到另一个 SPF |

| 限定符 | 含义 | 效果 |
|--------|------|------|
| `-all` | 失败 | 拒绝未授权发件人 |
| `~all` | 软失败 | 接受但标记 |
| `?all` | 中立 | 无策略 |
| `+all` | 通过 | 允许所有（不安全） |

**限制**：最多 10 次 DNS 查询（include、a、mx、ptr、exists、redirect）。

## DKIM 记录查询
```
{selector}._domainkey.{domain} TXT
```
```
v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB...
```
| 标签 | 描述 |
|------|------|
| `v` | 版本（DKIM1） |
| `k` | 密钥类型（rsa、ed25519） |
| `p` | 公钥（Base64） |
| `t` | 标志（y=测试中，s=严格） |

常见选择器：`google`、`default`、`selector1`、`selector2`、`k1`、`mail`、`dkim`、`s1`、`s2`、`mandrill`、`smtpapi`

## DMARC 记录查询
```
_dmarc.{domain} TXT
```
```
v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100
```
| 标签 | 值 | 描述 |
|------|---|------|
| `p` | none/quarantine/reject | 域名策略 |
| `sp` | none/quarantine/reject | 子域策略 |
| `pct` | 0-100 | 应用策略的邮件百分比 |
| `rua` | mailto:URI | 汇总报告目标地址 |
| `ruf` | mailto:URI | 取证报告目标地址 |
| `adkim` | r/s | DKIM 对齐方式（宽松/严格） |
| `aspf` | r/s | SPF 对齐方式（宽松/严格） |

## 风险评分
| 条件 | 分数 |
|------|------|
| 无 SPF 记录 | +40 严重 |
| SPF +all | +40 严重 |
| SPF ~all | +10 中等 |
| 无 DKIM | +25 高 |
| 无 DMARC | +40 严重 |
| DMARC p=none | +25 高 |
| DMARC pct < 100 | +10 中等 |

# API 参考：实施 DMARC/DKIM/SPF 邮件安全

## dnspython DNS 查询

```python
import dns.resolver
# SPF 查询
answers = dns.resolver.resolve("example.com", "TXT")
# DMARC 查询
answers = dns.resolver.resolve("_dmarc.example.com", "TXT")
# DKIM 查询
answers = dns.resolver.resolve("selector._domainkey.example.com", "TXT")
```

## SPF 记录语法

| 机制 | 示例 | 含义 |
|------|------|------|
| `include:` | `include:_spf.google.com` | 授权发件人 |
| `ip4:` | `ip4:203.0.113.0/24` | 允许 IP 段 |
| `-all` | 记录结尾 | 硬失败（拒绝其他） |
| `~all` | 记录结尾 | 软失败（弱拒绝） |
| `+all` | 记录结尾 | 允许所有（不安全） |

## DMARC 策略等级

| 策略 | 动作 | 缺失风险 |
|------|------|---------|
| `p=reject` | 拒绝未通过的邮件 | 推荐配置 |
| `p=quarantine` | 投递至垃圾邮件 | 可接受 |
| `p=none` | 仅监控 | HIGH 风险 |

## 推荐 DNS 记录

```
# SPF
v=spf1 include:_spf.google.com -all

# DMARC
v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com; adkim=s; aspf=s

# DKIM（由邮件提供商生成密钥）
selector._domainkey.example.com TXT "v=DKIM1; k=rsa; p=MIIBIjAN..."
```

### 参考资料

- SPF RFC 7208: https://www.rfc-editor.org/rfc/rfc7208
- DMARC RFC 7489: https://www.rfc-editor.org/rfc/rfc7489
- DKIM RFC 6376: https://www.rfc-editor.org/rfc/rfc6376
- dnspython: https://dnspython.readthedocs.io/

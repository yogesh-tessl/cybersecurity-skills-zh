# API 参考：执行 DMARC 策略强制推广

## 使用的库

- **dnspython**（dns.resolver）：查询 DMARC、SPF、DKIM 的 DNS TXT 记录

## CLI 接口

```
python agent.py check --domain example.com
python agent.py audit --domains example.com example.org [--selectors default google k1]
```

## 核心函数

### `check_dmarc(domain)` — 查询 `_dmarc.<domain>` TXT 记录
### `check_spf(domain)` — 查询域名 TXT 记录中的 `v=spf1`
### `check_dkim(domain, selector)` — 查询 `<selector>._domainkey.<domain>`
### `audit_domains(domains, selectors)` — 完整的 DMARC/SPF/DKIM 审计并评分

## DMARC 策略级别

| 策略 | 执行效果 | 评分 |
|------|----------|------|
| `none` | 无执行（仅监控） | 0 |
| `quarantine` | 可疑邮件发送到垃圾邮件箱 | +20 |
| `reject` | 未授权邮件被拒绝 | +40 |

## 依赖项

```
pip install dnspython>=2.4
```

# API 参考：狩猎基于 DNS 的持久化

## SecurityTrails API

```bash
# 获取当前 DNS 记录
curl -s "https://api.securitytrails.com/v1/domain/example.com" \
  -H "APIKEY: ${ST_API_KEY}"

# 获取子域名
curl -s "https://api.securitytrails.com/v1/domain/example.com/subdomains" \
  -H "APIKEY: ${ST_API_KEY}"

# 历史 A 记录
curl -s "https://api.securitytrails.com/v1/history/example.com/dns/a" \
  -H "APIKEY: ${ST_API_KEY}"

# 历史 NS 记录
curl -s "https://api.securitytrails.com/v1/history/example.com/dns/ns" \
  -H "APIKEY: ${ST_API_KEY}"

# WHOIS 历史
curl -s "https://api.securitytrails.com/v1/history/example.com/whois" \
  -H "APIKEY: ${ST_API_KEY}"
```

## 需要狩猎的 DNS 记录类型

| 记录 | 持久化风险 | 检测方法 |
|------|----------|---------|
| A/AAAA | IP 劫持至攻击者基础设施 | 与基线对比 |
| CNAME | 通过悬空记录实现子域名接管 | 解析目标，检查 NXDOMAIN |
| NS | 完整区域委派劫持 | 与注册商 NS 对比 |
| MX | 邮件拦截 | 监控未授权 MX |
| TXT | C2 数据外泄通道 | 检查编码的载荷 |
| 通配符（*） | 通配子域名解析 | 测试随机子域名解析 |

## 悬空 CNAME 服务（子域名接管）

| 服务 | CNAME 模式 | 接管方法 |
|------|-----------|---------|
| AWS S3 | *.s3.amazonaws.com | 创建同名存储桶 |
| GitHub Pages | *.github.io | 创建同名仓库 |
| Azure Web Apps | *.azurewebsites.net | 注册应用名称 |
| Heroku | *.herokuapp.com | 创建同名应用 |
| Shopify | *.myshopify.com | 认领自定义域名 |
| CloudFront | *.cloudfront.net | 创建同名分发 |

## 用于狩猎的 dig 命令

```bash
# 检查所有记录类型
dig ANY example.com +noall +answer

# 测试通配符记录
dig A randomtest123.example.com +short

# 检查 NS 委派链
dig NS example.com +trace

# 验证 DNSSEC
dig DNSKEY example.com +dnssec +short

# 检查区域传输（仅授权测试）
dig AXFR example.com @ns1.example.com
```

## MITRE ATT&CK DNS 技术

| 技术 | ID | 描述 |
|------|----|------|
| DNS 劫持 | T1584.001 | 修改 DNS 记录以重定向流量 |
| DNS 服务器 | T1583.002 | 获取 DNS 服务器用于 C2 |
| 域前置 | T1090.004 | 使用 CDN 掩盖 C2 |
| DNS 隧道 | T1572 | 在 DNS 查询中编码数据 |

### 参考资料

- SecurityTrails API: https://securitytrails.com/corp/api
- Can I Take Over XYZ: https://github.com/EdOverflow/can-i-take-over-xyz
- 被动 DNS 数据库: https://www.farsightsecurity.com/solutions/dnsdb/

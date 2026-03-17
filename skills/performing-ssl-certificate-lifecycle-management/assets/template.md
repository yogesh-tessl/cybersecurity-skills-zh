# SSL 证书全生命周期管理模板

## 证书清单模板

| 域名 | 类型 | CA | 签发日期 | 到期日期 | 剩余天数 | 状态 |
|--------|------|-----|--------|---------|-----------|--------|
| example.com | DV | Let's Encrypt | 2024-01-01 | 2024-04-01 | 90 | 正常 |
| api.example.com | DV | DigiCert | 2024-01-01 | 2025-01-01 | 365 | 正常 |

## 监控阈值

```yaml
monitoring:
  ok_threshold: 30        # 天（正常）
  warning_threshold: 15   # 天（警告）
  critical_threshold: 7   # 天（严重）
  check_interval: 86400   # 秒（每日）
  notification:
    email: security@example.com
    slack: "#cert-alerts"
```

## CSR 生成命令

```bash
# ECDSA（推荐）
openssl ecparam -genkey -name prime256v1 -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=example.com"

# RSA 4096
openssl genrsa -out server.key 4096
openssl req -new -key server.key -out server.csr -subj "/CN=example.com"
```

## 续签自动化（certbot）

```bash
# 初始签发
certbot certonly --nginx -d example.com -d www.example.com

# 自动续签（cron）
0 0 * * * certbot renew --quiet --deploy-hook "systemctl reload nginx"
```

## 吊销检查清单

- [ ] 识别受影响证书
- [ ] 联系 CA 启动吊销流程
- [ ] 提供吊销原因（密钥泄露、停止使用等）
- [ ] 验证 CRL/OCSP 中的吊销状态
- [ ] 签发替换证书
- [ ] 将替换证书部署至所有受影响服务器
- [ ] 更新证书清单
- [ ] 记录事件

# API 参考：测试敏感数据暴露

## requests 库

### TLS 验证
```python
# 检查 HTTP 到 HTTPS 的重定向
resp = requests.get("http://target.com/", allow_redirects=False)

# 检查 HSTS 头部
resp = requests.get("https://target.com/")
hsts = resp.headers.get("Strict-Transport-Security", "")
```

## 密钥检测模式
| 模式 | 正则表达式 | 示例 |
|---------|-------|---------|
| AWS 访问密钥 | `AKIA[0-9A-Z]{16}` | AKIAIOSFODNN7EXAMPLE |
| Google API 密钥 | `AIza[0-9A-Za-z\-_]{35}` | AIzaSyA... |
| Stripe 密钥 | `sk_live_[0-9a-zA-Z]{24,}` | sk_live_... |
| GitHub Token | `ghp_[a-zA-Z0-9]{36}` | ghp_xxxx... |
| 私钥 | `-----BEGIN PRIVATE KEY-----` | PEM 格式 |

## 暴露文件检查
| 文件 | 风险 |
|------|------|
| `.env` | 含密钥的环境变量 |
| `.git/config` | Git 配置（可能含 Token） |
| `config.json` | 应用程序配置 |
| `.aws/credentials` | AWS 访问密钥 |
| `phpinfo.php` | 服务器配置泄露 |

## 不应出现在 API 响应中的敏感字段
- `password`、`password_hash`、`salt`
- `ssn`、`credit_card`、`cvv`
- `api_key`、`secret_key`、`private_key`
- `access_token`、`refresh_token`

## 敏感页面的 Cache-Control 设置
```
Cache-Control: no-store, no-cache, must-revalidate
Pragma: no-cache
```

## 参考资料
- OWASP A02:2021 加密失败：https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
- OWASP 敏感数据暴露：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/
- trufflehog：https://github.com/trufflesecurity/trufflehog
- gitleaks：https://github.com/gitleaks/gitleaks

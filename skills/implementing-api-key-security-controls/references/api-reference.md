# API 参考：实施 API 密钥安全控制

## 安全密钥生成

```python
import secrets, hashlib
key = f"sk_{secrets.token_hex(32)}"
key_hash = hashlib.sha256(key.encode()).hexdigest()  # 仅存储哈希值
```

## 泄露密钥特征模式

| 模式 | 服务 |
|------|------|
| `sk_live_[a-zA-Z0-9]{24,}` | Stripe |
| `AKIA[0-9A-Z]{16}` | AWS |
| `AIza[0-9A-Za-z_-]{35}` | Google |
| `ghp_[a-zA-Z0-9]{36}` | GitHub PAT |
| `sk-[a-zA-Z0-9]{48}` | OpenAI |

## 密钥轮换策略

| 条件 | 阈值 | 严重性 |
|------|------|--------|
| 密钥使用超过 90 天 | 必须轮换 | HIGH |
| 30 天内未使用 | 候选吊销 | MEDIUM |
| 通配符权限范围 | 需缩小权限 | HIGH |
| 跨 IP 共享 | 可能泄露 | HIGH |

## TruffleHog 扫描

```bash
trufflehog filesystem --directory /path/to/code --json
trufflehog git https://github.com/org/repo --json
```

## GitHub Secret Scanning API

```bash
curl -H "Authorization: token $TOKEN" \
  https://api.github.com/repos/OWNER/REPO/secret-scanning/alerts
```

### 参考资料

- GitHub Secret Scanning: https://docs.github.com/en/code-security/secret-scanning
- TruffleHog: https://github.com/trufflesecurity/trufflehog
- OWASP API Key Management: https://cheatsheetseries.owasp.org/cheatsheets/API_Security_Cheat_Sheet.html

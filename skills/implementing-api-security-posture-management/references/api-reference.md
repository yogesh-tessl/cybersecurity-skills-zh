# API 参考：实施 API 安全态势管理

## 从流量中发现 API

```python
import re
# 路径归一化：/users/123 -> /users/{id}
normalized = re.sub(r"/\d+", "/{id}", path)
normalized = re.sub(r"/[0-9a-f-]{8,}", "/{id}", normalized)
```

## API 敏感性分类

| 类别 | 路径特征 | 敏感级别 |
|------|---------|---------|
| PII（个人信息）| `/users`、`/profile`、`/account` | HIGH |
| 金融（Financial）| `/payments`、`/billing` | HIGH |
| 认证（Auth）| `/login`、`/token`、`/oauth` | HIGH |
| 管理（Admin）| `/admin`、`/config` | HIGH |
| 健康检查（Health）| `/health`、`/status` | LOW |

## 风险评分模型

| 因素 | 分值 | 说明 |
|------|------|------|
| 高敏感数据 | +30 | PII、金融、认证 |
| 高错误率（>10%） | +20 | 可能遭滥用 |
| 变更类方法 | +10 | PUT、DELETE、PATCH |
| 高消费者数量 | +10 | 攻击面扩大 |
| 认证端点 | +15 | 凭据攻击目标 |

## 42Crunch API 审计

```bash
# CI/CD 集成
curl -X POST https://platform.42crunch.com/api/v1/apis \
  -H "X-API-KEY: $API_KEY" \
  -F "file=@openapi.yaml"
```

## Salt Security API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
# 发现影子 API（Shadow APIs）
resp = requests.get("https://api.salt.security/v1/apis", headers=headers)
```

### 参考资料

- OWASP API Security Top 10: https://owasp.org/API-Security/
- 42Crunch: https://42crunch.com/
- Salt Security: https://salt.security/

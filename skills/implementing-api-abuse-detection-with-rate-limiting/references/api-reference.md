# API 参考：使用速率限制实施 API 滥用检测

## Redis 令牌桶（Python）

```python
import redis, time
r = redis.Redis()

# 基于 Lua 的原子令牌桶
lua = """
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens') or ARGV[1])
local last = tonumber(redis.call('HGET', KEYS[1], 'last') or ARGV[3])
local elapsed = ARGV[3] - last
tokens = math.min(tonumber(ARGV[1]), tokens + elapsed * tonumber(ARGV[2]))
if tokens >= 1 then
    tokens = tokens - 1
    redis.call('HMSET', KEYS[1], 'tokens', tokens, 'last', ARGV[3])
    return 1
end
return 0
"""
allowed = r.eval(lua, 1, f"rl:{client_ip}", max_tokens, refill_rate, time.time())
```

## 速率限制响应头

| 请求头 | 描述 |
|--------|------|
| `X-RateLimit-Limit` | 允许的最大请求数 |
| `X-RateLimit-Remaining` | 剩余可用请求数 |
| `X-RateLimit-Reset` | 限制重置的 Unix 时间戳 |
| `Retry-After` | 客户端可重试前的等待秒数 |

## NGINX 速率限制

```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
location /api/ {
    limit_req zone=api burst=20 nodelay;
    limit_req_status 429;
}
```

## 滥用检测阈值

| 攻击类型 | 指标 | 阈值 |
|---------|------|------|
| 暴力破解（Brute Force） | 每 IP 认证失败次数 | 5 分钟内 > 10 次 |
| 凭据填充（Credential Stuffing） | 每 IP 唯一用户名数 | > 20 |
| API 爬取（API Scraping） | 每 IP 请求数 | > 500 次/小时 |
| 绕过限制（Rate Bypass） | User-Agent 轮换 | > 10 个不同 UA |

## Flask-Limiter

```python
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app, default_limits=["100/minute"])

@app.route("/api/login")
@limiter.limit("5/minute")
def login():
    pass
```

### 参考资料

- Redis Rate Limiting: https://redis.io/glossary/rate-limiting/
- Flask-Limiter: https://flask-limiter.readthedocs.io/
- IETF RateLimit Headers: https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/

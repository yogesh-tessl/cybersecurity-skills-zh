# 认证异常检测 API 参考

## Azure AD 登录日志（Microsoft Graph）

```bash
# 查询登录日志
GET https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=createdDateTime ge 2024-01-01
Authorization: Bearer <token>

# 风险登录
GET https://graph.microsoft.com/v1.0/identityProtection/riskyUsers
```

## Okta 系统日志 API

```bash
# 查询认证事件
curl "https://your-org.okta.com/api/v1/logs?filter=eventType+eq+%22user.session.start%22&since=2024-01-01" \
  -H "Authorization: SSWS <api_token>"

# 过滤失败登录
curl "https://your-org.okta.com/api/v1/logs?filter=outcome.result+eq+%22FAILURE%22" \
  -H "Authorization: SSWS <api_token>"
```

## 用于认证监控的 Windows 事件 ID

| 事件 ID | 描述 |
|----------|-------------|
| 4624 | 成功登录 |
| 4625 | 登录失败 |
| 4648 | 使用显式凭据登录 |
| 4672 | 分配特殊权限 |
| 4768 | Kerberos TGT 请求 |
| 4769 | Kerberos 服务票据请求 |
| 4771 | Kerberos 预认证失败 |
| 4776 | NTLM 凭据验证 |

## Splunk SPL 检测查询

```spl
# 暴力破解检测
index=auth result="failure"
| bin _time span=10m
| stats count by user src_ip _time
| where count >= 10

# 密码喷洒检测
index=auth result="failure"
| bin _time span=30m
| stats dc(user) as targets count by src_ip _time
| where targets >= 10

# 不可能旅行
index=auth result="success"
| iplocation src_ip
| sort user _time
| streamstats last(lat) as prev_lat last(lon) as prev_lon last(_time) as prev_time by user
| eval dist=6371*2*asin(sqrt(pow(sin((lat-prev_lat)*pi()/360),2)+cos(prev_lat*pi()/180)*cos(lat*pi()/180)*pow(sin((lon-prev_lon)*pi()/360),2)))
| eval speed=dist/((_time-prev_time)/3600)
| where speed > 900 AND dist > 100
```

## 使用 MaxMind 的 GeoIP（Python）

```python
import geoip2.database
reader = geoip2.database.Reader('/opt/geoip/GeoLite2-City.mmdb')
response = reader.city('203.0.113.50')
print(response.city.name, response.location.latitude, response.location.longitude)
reader.close()
```

## 孤立森林（scikit-learn）

```python
from sklearn.ensemble import IsolationForest
model = IsolationForest(n_estimators=200, contamination=0.01, random_state=42)
model.fit(X)
predictions = model.predict(X)  # -1 = 异常，1 = 正常
scores = model.score_samples(X)  # 分数越低越异常
```

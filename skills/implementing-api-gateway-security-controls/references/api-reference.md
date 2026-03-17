# API 参考：实施 API 网关安全控制

## AWS API Gateway（boto3）

```python
import boto3
client = boto3.client("apigateway")
apis = client.get_rest_apis()["items"]
method = client.get_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")
# 检查：authorizationType、apiKeyRequired、requestValidatorId
stages = client.get_stages(restApiId=api_id)["item"]
# 检查：accessLogSettings、methodSettings throttling
```

## Kong Admin API

```bash
# 列出服务及其插件
curl http://localhost:8001/services
curl http://localhost:8001/services/{id}/plugins

# 启用速率限制
curl -X POST http://localhost:8001/services/{id}/plugins \
  -d "name=rate-limiting" -d "config.minute=100"

# 启用 JWT 认证
curl -X POST http://localhost:8001/services/{id}/plugins \
  -d "name=jwt"
```

## 安全控制检查清单

| 控制项 | 网关 | 缺失风险 |
|--------|------|---------|
| 认证（JWT/OAuth） | 全部 | CRITICAL |
| 速率限制（Rate Limiting） | 全部 | HIGH |
| 请求校验 | 全部 | MEDIUM |
| 访问日志 | 全部 | HIGH |
| TLS/mTLS | 全部 | CRITICAL |
| CORS 策略 | 全部 | MEDIUM |
| IP 限制 | 全部 | LOW |

## NGINX 网关安全配置

```nginx
location /api/ {
    limit_req zone=api burst=20 nodelay;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass http://backend;
    add_header X-Content-Type-Options nosniff;
    add_header X-Frame-Options DENY;
}
```

### 参考资料

- AWS API Gateway: https://docs.aws.amazon.com/apigateway/
- Kong Gateway: https://docs.konghq.com/gateway/
- Azure APIM: https://learn.microsoft.com/en-us/azure/api-management/

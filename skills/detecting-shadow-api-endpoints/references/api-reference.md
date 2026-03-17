# API参考：检测影子API端点

## OpenAPI 3.0规范结构

### 加载路径
```json
{
  "openapi": "3.0.0",
  "paths": {
    "/api/users": {
      "get": { "summary": "List users" },
      "post": { "summary": "Create user" }
    },
    "/api/users/{id}": {
      "get": { "summary": "Get user by ID" }
    }
  }
}
```

### 关键字段
| 字段 | 描述 |
|-------|-------------|
| `paths` | URL路径到操作的映射 |
| `servers[].url` | API的基础URL |
| `components.securitySchemes` | 认证方法 |

## Web访问日志格式

### Apache/Nginx组合日志
```
127.0.0.1 - frank [10/Oct/2024:13:55:36 -0700] "GET /api/users HTTP/1.1" 200 2326
```

### 正则表达式模式
```python
r'(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)'
```

| 组 | 内容 |
|-------|---------|
| 1 | 客户端IP |
| 2 | 时间戳 |
| 3 | HTTP方法 |
| 4 | 请求路径 |
| 5 | 状态码 |
| 6 | 响应大小 |

## 路径规范化模式

### ID替换
```python
re.sub(r'/\d+', '/{id}', path)                    # /users/123 -> /users/{id}
re.sub(r'/[0-9a-f]{24,}', '/{id}', path)          # MongoDB ObjectId
re.sub(r'/[0-9a-f-]{36}', '/{uuid}', path)        # UUID v4
```

## OWASP API安全Top 10（2023）

| # | 风险 | 与影子API的关联 |
|---|------|--------------------------|
| API1 | 越权对象访问 | 影子端点可能缺少认证 |
| API2 | 认证失效 | 未记录的认证绕过 |
| API5 | 功能级授权失效 | 管理端点暴露 |
| API9 | 不当的清单管理 | 影子API的核心风险 |

## Akamai API Discovery

### 列出已发现的API
```http
GET https://cloud.akamai.com/api-gateway/v1/apis/discovered
Authorization: Bearer {token}
```

## AWS API Gateway — 导出API
```bash
aws apigateway get-export \
    --rest-api-id abc123 \
    --stage-name prod \
    --export-type oas30 \
    exported-api.json
```

## Burp Suite Enterprise — API扫描
```http
POST https://burp-enterprise/api/v1/scans
Content-Type: application/json

{
  "scan_type": "api_discovery",
  "target_url": "https://api.example.com",
  "openapi_spec": "https://api.example.com/openapi.json"
}
```

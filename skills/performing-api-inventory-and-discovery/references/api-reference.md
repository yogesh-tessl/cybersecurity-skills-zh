# API 清点与发现 — API 参考

## 依赖库

| 库 | 安装方式 | 用途 |
|---------|---------|---------|
| requests | `pip install requests` | HTTP 探测和规范获取 |

## 常见 API 发现路径

| 路径 | 描述 |
|------|-------------|
| `/api/v1`, `/api/v2` | 版本化 REST API 根路径 |
| `/swagger.json` | Swagger 2.0 规范 |
| `/openapi.json` | OpenAPI 3.x 规范 |
| `/graphql` | GraphQL 端点 |
| `/graphiql`, `/playground` | GraphQL IDE（已启用内省） |
| `/api-docs`, `/docs` | API 文档页面 |
| `/.well-known/openid-configuration` | OIDC 发现 |
| `/health`, `/metrics` | 健康/监控端点 |

## OpenAPI 规范解析

```python
import requests
spec = requests.get("https://target.com/openapi.json").json()
for path, methods in spec["paths"].items():
    for method, details in methods.items():
        print(f"{method.upper()} {path} deprecated={details.get('deprecated', False)}")
```

## JavaScript API 提取模式

| 模式 | 匹配内容 |
|---------|---------|
| `fetch("/<path>")` | Fetch API 调用 |
| `axios.get("/<path>")` | Axios HTTP 调用 |
| `"/api/v1/<resource>"` | 字符串字面量 API 路径 |
| `"/v2/<resource>"` | 版本化 API 引用 |

## API 风险分类

| 类别 | 风险 | 示例 |
|----------|------|---------|
| 管理员/内部接口 | 高 | `/admin/api`, `/internal/` |
| 暴露的 GraphQL | 高 | 已启用内省的 `/graphql` |
| 公开文档 | 中 | `/swagger.json`, `/api-docs` |
| 已废弃/僵尸 | 高 | 已废弃但仍在响应 |
| 标准版本化接口 | 低 | `/api/v2/users` |

## OWASP API9:2023 — 不当资产管理

| 问题 | 描述 |
|-------|-------------|
| 影子 API | 未经审查部署的未记录端点 |
| 僵尸 API | 仍可访问的已废弃版本 |
| 缺少认证 | 跳过认证中间件的端点 |
| 版本蔓延 | 同时维护多个 API 版本 |

## 外部参考

- [OWASP API 安全 Top 10](https://owasp.org/API-Security/)
- [Swagger/OpenAPI 规范](https://swagger.io/specification/)
- [Kiterunner API 发现](https://github.com/assetnote/kiterunner)

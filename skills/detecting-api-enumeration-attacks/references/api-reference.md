# API参考：检测API枚举攻击

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| requests | `pip install requests` | WAF和SIEM API查询 |

## 检测技术

| 技术 | 指标 | 严重程度 |
|-----------|-----------|----------|
| 顺序ID枚举 | /api/users/1, /api/users/2, ... | 高 |
| 端点模糊测试 | /api/* 路径上高频404 | 高 |
| 速率滥用 | 单IP每分钟>50个API请求 | 中 |
| 路径发现 | 请求/swagger、/api-docs、/graphql | 高 |
| BOLA/IDOR探测 | 访问其他用户的资源ID | 严重 |

## NGINX组合日志格式

```
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
```

## 常见枚举路径

| 模式 | 描述 |
|---------|-------------|
| `/api/v1/users/{id}` | 用户ID枚举 |
| `/api/v1/accounts/{uuid}` | 账户UUID猜测 |
| `/graphql?query={__schema}` | GraphQL自省 |
| `/swagger/v1/swagger.json` | API文档发现 |
| `/api-docs`, `/.well-known` | 端点发现 |

## WAF规则类别

| 类别 | 描述 |
|----------|-------------|
| `rate-limit` | 请求速率超过阈值 |
| `api-abuse` | 自动化API枚举 |
| `bola` | 越权对象访问 |
| `scanner` | 已知扫描器/模糊测试工具User-Agent |

## OWASP API安全Top 10

| ID | 风险 |
|----|------|
| API1 | 越权对象访问（Broken Object Level Authorization） |
| API2 | 认证失效（Broken Authentication） |
| API3 | 对象属性级授权失效（Broken Object Property Level Auth） |
| API4 | 无限制资源消耗（Unrestricted Resource Consumption） |
| API5 | 功能级授权失效（Broken Function Level Authorization） |

## 外部参考

- [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [OWASP Testing Guide — API Testing](https://owasp.org/www-project-web-security-testing-guide/)
- [ModSecurity API Protection Rules](https://coreruleset.org/)

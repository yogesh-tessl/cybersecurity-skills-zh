# API 参考：使用 OWASP Top 10 测试 API 安全

## requests 库

### 安装
```bash
pip install requests
```

### 核心方法
| 方法 | 描述 |
|--------|-------------|
| `requests.get(url, headers=, params=, timeout=)` | 发送 GET 请求 |
| `requests.post(url, json=, headers=, timeout=)` | 发送 POST 请求 |
| `requests.put(url, json=, headers=)` | 发送 PUT 请求 |
| `requests.patch(url, json=, headers=)` | 发送 PATCH 请求 |
| `requests.delete(url, headers=)` | 发送 DELETE 请求 |
| `requests.options(url, headers=)` | 发送 OPTIONS 预检请求 |

### 响应对象
| 属性 | 描述 |
|-----------|-------------|
| `resp.status_code` | HTTP 状态码（200、401、403、429） |
| `resp.headers` | 响应头部字典 |
| `resp.json()` | 将响应体解析为 JSON |
| `resp.text` | 响应体字符串 |
| `resp.elapsed` | 响应时间（timedelta） |

## OWASP API 安全 Top 10（2023）
| 编号 | 风险 | 测试方法 |
|----|------|---------------|
| API1 | 对象级授权缺陷 | 使用其他用户 token 遍历对象 ID |
| API2 | 认证缺陷 | 暴力破解登录、测试 JWT 弱点 |
| API3 | 对象属性级授权缺陷 | 检查过度数据暴露和批量赋值 |
| API4 | 不受限资源消耗 | 测试分页限制、速率限制 |
| API5 | 功能级授权缺陷 | 以普通用户访问管理端点 |
| API6 | 不受限敏感流程访问 | 滥用 OTP、重置、注册流程 |
| API7 | 服务端请求伪造 | 在 URL 参数中注入内部 URL |
| API8 | 安全配置错误 | 检查头部、CORS、错误详细程度 |
| API9 | 不当资产管理 | 发现已废弃的 API 版本 |
| API10 | 不安全的 API 消费 | 测试第三方数据的信任边界 |

## 安全头部检查
| 头部 | 期望值 |
|--------|---------------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` 或 `SAMEORIGIN` |
| `Content-Security-Policy` | 严格策略 |

## 参考资料
- OWASP API 安全 Top 10：https://owasp.org/API-Security/
- OWASP 测试指南：https://owasp.org/www-project-web-security-testing-guide/
- requests 文档：https://docs.python-requests.org/

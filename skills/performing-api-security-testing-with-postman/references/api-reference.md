# 使用 Postman 进行 API 安全测试 — API 参考

## 工具

| 工具 | 安装方式 | 用途 |
|------|---------|---------|
| Newman | `npm install -g newman` | Postman 集合 CLI 运行器 |
| Postman | 从 postman.com 下载桌面应用 | 集合创建和手动测试 |

## Newman CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `newman run <collection.json>` | 执行集合 |
| `newman run <col> -e <env.json>` | 使用环境变量运行 |
| `newman run <col> --reporters cli,json` | 以 CLI 和 JSON 格式输出 |
| `newman run <col> --reporter-json-export out.json` | 导出 JSON 结果 |
| `newman run <col> --timeout-request 10000` | 10 秒请求超时 |
| `newman run <col> --delay-request 100` | 请求间 100 毫秒延迟 |

## Postman 测试脚本函数

| 函数 | 描述 |
|----------|-------------|
| `pm.response.code` | HTTP 响应状态码 |
| `pm.response.text()` | 响应体字符串 |
| `pm.response.json()` | 解析后的 JSON 响应 |
| `pm.expect(val).to.equal(x)` | Chai 断言 |
| `pm.expect(val).to.be.oneOf([])` | 值在预期集合中 |
| `pm.expect(val).to.not.include(s)` | 字符串不存在 |
| `pm.environment.set(k, v)` | 设置环境变量 |

## 集合模式（v2.1.0）

```json
{
  "info": {"name": "...", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
  "item": [{"name": "...", "request": {...}, "event": [{"listen": "test", "script": {...}}]}]
}
```

## OWASP API 安全测试

| 测试 | Postman 断言 |
|------|-------------------|
| BOLA/IDOR | 访问其他用户资源时期望返回 403/404 |
| 认证绕过 | 无有效令牌时期望返回 401 |
| 批量赋值 | 响应中角色字段被忽略 |
| 注入 | 响应中无 500 或堆栈跟踪 |
| 数据暴露 | 响应中无敏感字段 |

## 外部参考

- [Postman 学习中心](https://learning.postman.com/)
- [Newman 文档](https://github.com/postmanlabs/newman)
- [Postman 测试脚本](https://learning.postman.com/docs/writing-scripts/test-scripts/)

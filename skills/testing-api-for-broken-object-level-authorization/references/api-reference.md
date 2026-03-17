# API 参考：测试 API 的对象级授权失效漏洞

## BOLA 测试类型

| 测试 | 方法 | 严重性 |
|------|------|--------|
| 水平读取 | 使用攻击者令牌 GET 受害者资源 | 高 |
| 水平写入 | PATCH/PUT 受害者资源 | 严重 |
| 水平删除 | DELETE 受害者资源 | 严重 |
| ID 枚举 | 顺序/可预测 ID 访问 | 高 |
| 方法绕过 | 对同一资源使用不同 HTTP 方法 | 高 |
| 批量请求 | 在批量端点中包含受害者 ID | 高 |
| 嵌套资源 | 通过交换父资源访问子资源 | 高 |

## 对象 ID 类型

| 类型 | 示例 | 可预测性 |
|------|------|----------|
| 顺序整数 | `/orders/1042` | 高 |
| UUID v4 | `/orders/550e8400-...` | 低 |
| 编码/base64 | `/orders/MTAwMg==` | 中 |
| 复合 | `/users/42/orders/1042` | 高 |
| 别名 | `/profiles/john-doe` | 中 |

## OWASP API1:2023 检查项

| 检查项 | 描述 |
|--------|------|
| 每对象授权 | 每次对象访问都验证所有权 |
| 数据层执行 | WHERE user_id = authenticated_user.id |
| 速率限制 | 减缓枚举尝试 |
| UUID 替代顺序 ID | 降低可预测性 |
| 批量端点授权 | 验证数组中的所有 ID |

## 自动化工具

| 工具 | 用途 |
|------|------|
| Autorize（Burp） | 自动化 BOLA 检测 |
| OWASP ZAP 访问控制 | 授权边界测试 |
| ffuf | 大规模 ID 枚举 |
| Postman | 手动 BOLA 测试 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | HTTP API 调用 |
| `json` | 标准库 | 响应解析 |

## 参考资料

- OWASP API Security：https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- Autorize：https://github.com/Quitten/Autorize

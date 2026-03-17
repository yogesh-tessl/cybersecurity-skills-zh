# API 参考：GraphQL 安全评估

## GraphQL 内省查询

```graphql
{
  __schema {
    queryType { name }
    mutationType { name }
    types { name kind fields { name type { name kind } } }
  }
}
```

## 安全测试端点

| 测试 | 查询 | 预期的安全响应 |
|------|-------|-------------------------|
| 内省 | `{ __schema { types { name } } }` | 错误：内省已禁用 |
| 深度限制 | 嵌套的 `{ users { friends { ... } } }` | 错误：超过最大深度 |
| 批量查询 | `[{query: "..."}, {query: "..."}]` | 错误或仅允许单个查询 |
| 别名 | `{ a1: __typename a2: __typename ... }` | 错误：超过别名限制 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | GraphQL POST 请求的 HTTP 客户端 |
| `gql` | >=3.4 | 带传输支持的 Python GraphQL 客户端 |

## graphql-cop CLI

```bash
pip install graphql-cop
graphql-cop -t https://target.example.com/graphql
```

## clairvoyance（模式枚举）

```bash
python3 -m clairvoyance -u <url> -w <wordlist> -o schema.json
```

## 参考资料

- GraphQL 规范：https://spec.graphql.org/
- InQL Burp 扩展：https://github.com/doyensec/inql
- clairvoyance：https://github.com/nikitastupin/clairvoyance
- graphql-cop：https://github.com/dolevf/graphql-cop
- CSP Evaluator：https://csp-evaluator.withgoogle.com/

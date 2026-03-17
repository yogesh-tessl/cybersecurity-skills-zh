# API 参考：执行 GraphQL 自省攻击

## 使用的库

- **requests**：发送 GraphQL 自省查询和深度测试负载

## CLI 接口

```
python agent.py introspect --url <graphql_endpoint> [--auth-header "Bearer token"]
python agent.py depth --url <graphql_endpoint> [--max-depth 10]
```

## 核心函数

### `run_introspection(url, headers)` — 执行 `__schema` 自省查询

返回：类型、查询、变更、敏感字段检测结果。

### `test_depth_limit(url, max_depth, headers)` — 测试查询深度执行限制

发送递增嵌套查询以检测缺失的深度限制。

## 敏感字段模式

`password`、`token`、`secret`、`credential`、`ssn`、`credit_card`、`api_key`

## 依赖项

```
pip install requests
```

# API 参考：执行 GraphQL 深度限制攻击

## 使用的库

- **requests**：发送包含深度/宽度/批量负载的 GraphQL 查询
- **time**：测量响应延迟以检测资源耗尽

## CLI 接口

```
python agent.py depth --url <endpoint> [--max-depth 20] [--auth-header "Bearer token"]
python agent.py circular --url <endpoint> --type-a User --field-a posts --type-b Post --field-b author [--depth 10]
python agent.py batch --url <endpoint> [--count 50]
python agent.py width --url <endpoint> [--width 50] [--depth 5]
```

## 核心函数

### `build_nested_query(field_name, depth, leaf)` — 构造嵌套查询负载

生成递进式深度嵌套的 GraphQL 查询，用于深度限制探测。

### `test_depth_limit(url, max_depth, headers)` — 探测深度执行限制

发送深度从 1 到 max_depth 的递增查询。严重性分类：
HIGH（允许 >=15 层）、MEDIUM（允许 >=8 层）、LOW（<8 层）。

### `test_circular_query(url, type_a, field_a, type_b, field_b, depth)` — 测试循环引用

构建交替的 A.field_a -> B.field_b 链，测试循环查询处理能力。

### `test_batch_query(url, count, headers)` — 测试批量查询绕过

发送 N 个查询的数组，检查批量查询是否绕过单查询深度限制。

### `test_resource_exhaustion(url, width, depth, headers)` — 测试宽+深查询

将字段宽度（别名）与嵌套深度结合，若响应超过 5 秒则标记为 SLOW_RESPONSE。

## 严重性分类

- **HIGH**：无深度限制或限制 >= 15 层
- **MEDIUM**：深度限制 8-14 层或接受批量查询
- **LOW**：深度限制 < 8 层且有适当执行

## 依赖项

```
pip install requests
```

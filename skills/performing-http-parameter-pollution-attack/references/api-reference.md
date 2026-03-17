# API 参考 — 执行 HTTP 参数污染攻击

## 使用的库
- **requests**：发送带有重复/编码参数的 HTTP 请求
- **urllib.parse**：URL 编码和参数操控

## CLI 接口
```
python agent.py precedence --url <目标> [--param id]
python agent.py test --url <目标> [--method GET|POST]
python agent.py waf --url <目标> --param <名称> --value <被阻止的值>
```

## 核心函数

### `test_parameter_precedence(url, param_name, headers)` — 检测服务器参数处理方式
发送重复参数以确定服务器使用第一个（FIRST）、最后一个（LAST）、两者（BOTH）或未知（UNKNOWN）值。
测试三对值以建立一致的行为模式。

### `test_hpp_payloads(url, method, headers)` — 执行 HPP 载荷套件
三类载荷：
- **duplicate_param**：基本重复参数注入
- **encoding_bypass**：URL 编码、空字节、CRLF 注入
- **array_syntax**：PHP 数组、逗号分隔、索引数组

将响应与基准进行比较以检测异常（状态/长度变化）。

### `test_waf_bypass(url, blocked_param, blocked_value, headers)` — 测试 WAF 规避
五种绕过技术：直接、duplicate_first、duplicate_last、encoded、array 语法。
检测是否有技术绕过了 WAF 过滤（状态 403/406/429 = 被阻止）。

## 载荷分类
| 分类 | 数量 | 用途 |
|---|---|---|
| duplicate_param | 3 | 参数优先级滥用 |
| encoding_bypass | 3 | URL 编码 / CRLF 注入 |
| array_syntax | 3 | PHP/框架数组处理 |

## 依赖
```
pip install requests
```

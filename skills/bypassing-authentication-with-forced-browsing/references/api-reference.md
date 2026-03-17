# API 参考：强制浏览身份验证绕过 Agent

## 概述

测试 Web 应用程序中未受保护的端点、通过 HTTP 方法和路径规范化进行的身份验证绕过以及暴露的敏感文件。仅用于授权渗透测试。

## 依赖

| 包 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 向目标端点发送 HTTP 请求 |

## CLI 用法

```bash
# 测试常见管理路径
python agent.py --target https://target.example.com --admin-paths --session-cookie <token>

# 使用自定义字典测试
python agent.py --target https://target.example.com --wordlist /path/to/wordlist.txt
```

## 参数

| 参数 | 是否必需 | 描述 |
|----------|----------|-------------|
| `--target` | 是 | 目标基础 URL |
| `--wordlist` | 否 | 目录/文件字典路径 |
| `--session-cookie` | 否 | 用于认证对比的有效会话 cookie |
| `--admin-paths` | 否 | 使用内置常见管理路径列表 |
| `--output` | 否 | 输出文件（默认：`forced_browsing_report.json`） |

## 核心函数

### `test_endpoint(base_url, path, session_cookie)`
带和不带身份验证测试端点，比较响应状态和大小以检测身份验证绕过。

### `enumerate_directories(base_url, wordlist, session_cookie)`
遍历字典路径，记录状态为 200、301、302 或 403 的响应。

### `test_http_method_bypass(base_url, path)`
在受保护端点上测试 GET、POST、PUT、DELETE、PATCH、OPTIONS、HEAD，以查找基于方法的绕过。

### `test_path_traversal_bypass(base_url, path)`
针对受保护路径测试 URL 规范化变体（大小写变更、路径遍历、编码、分号）。

### `check_sensitive_files(base_url)`
检查暴露的 `.env`、`.git`、备份文件和配置文件。

### `generate_report(findings, method_results, sensitive_files)`
将所有发现编译为结构化 JSON 渗透测试报告。

## 输出模式

```json
{
  "total_endpoints_found": 15,
  "auth_bypass_candidates": [{"path": "/admin", "unauth_status": 200}],
  "accessible_without_auth": [...],
  "http_method_bypass": {"/admin": {"GET": 403, "PUT": 200}},
  "sensitive_files_exposed": [{"path": ".env", "size": 1024}]
}
```

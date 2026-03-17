# API 参考：SSL 剥离评估 Agent

## 概述

通过 curl 子进程调用，自动化检查 HSTS 头部、预加载列表状态、重定向链、混合内容和安全头部，实现 SSL 剥离（SSL Stripping）漏洞评估。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| subprocess | stdlib | 运行 curl 进行 HTTP 头部检查 |
| re | stdlib | HSTS 头部值的正则解析 |
| json | stdlib | 解析 hstspreload.org API 响应 |

## 所需外部工具

| 工具 | 用途 |
|------|------|
| curl | HTTP/HTTPS 头部和内容获取 |

## 核心函数

### `check_hsts_header(target_url)`
获取响应头并解析 Strict-Transport-Security 值。
- **返回**：`dict`，包含 `hsts_present`、`max_age`、`include_subdomains`、`preload`

### `check_hsts_preload(domain)`
查询 hstspreload.org API 检查浏览器预加载列表包含情况。
- **返回**：`dict`，包含 `status` 和布尔值 `preloaded`

### `check_redirect_chain(url)`
跟踪 HTTP 重定向以验证 HTTPS 升级行为。
- **返回**：`dict`，包含 `initial_url`、`final_url`、`upgrades_to_https`

### `check_mixed_content(url)`
扫描 HTTPS 页面的 HTML 中是否有 HTTP 资源引用。
- **返回**：`dict`，包含 `mixed_content_found` 和 `http_reference_count`

### `check_security_headers(url)`
检查 CSP、X-Content-Type-Options、X-Frame-Options 和 Upgrade-Insecure-Requests。
- **返回**：`dict[str, bool]` - 头部名称到是否存在的映射

### `run_assessment(targets)`
对目标域名列表执行完整评估流水线。
- **参数**：`targets`（list[str]）- 域名列表
- **返回**：`list[dict]` - 每个目标的评估结果，包含 `ssl_strip_risk`

## 风险等级

| 等级 | 判断标准 |
|------|----------|
| HIGH | 无 HSTS 头部 |
| MEDIUM | 有 HSTS 但不在预加载列表中 |
| LOW | 有 HSTS 且已加入预加载列表 |

## 使用方法

```bash
python agent.py example.com banking.example.com api.example.com
```

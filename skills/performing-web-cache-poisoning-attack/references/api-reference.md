# API 参考：Web 缓存投毒攻击 Agent

## 概述

通过识别 CDN 基础设施、测试未纳入缓存键的头部是否存在反射和缓存行为，以及检查缓存欺骗路径，对 Web 应用程序进行缓存投毒漏洞测试。

## 依赖

| 包 | 版本 | 用途 |
|---------|---------|---------|
| requests | >= 2.28 | 带自定义头部的 HTTP 请求 |

## 核心函数

### `identify_cache_layer(target_url)`
从响应头部检测缓存基础设施（Cloudflare、Varnish、Akamai、Fastly、CloudFront）。
- **返回值**：`dict`，包含 `cdn_detected`、缓存头部信息

### `test_cache_hit_miss(target_url)`
使用缓存破坏参数发送 3 次连续请求，观察 HIT/MISS 变化。
- **返回值**：`dict`，包含每次请求的缓存状态

### `test_unkeyed_headers(target_url)`
测试 10 个常见的未纳入缓存键的头部（X-Forwarded-Host、X-Original-URL 等）是否存在反射和缓存投毒。
- **流程**：发送头部 -> 检查反射 -> 不带头部重新请求 -> 验证缓存投毒
- **返回值**：`list[dict]`，包含 `reflected`、`cached_poison`、`risk`

### `test_cache_key_normalization(target_url)`
测试额外参数、片段标识符和尾部斜杠的缓存键处理方式。
- **返回值**：`list[dict]`，变体测试结果

### `test_cache_deception(target_url)`
通过以静态文件扩展名（.css、.js、.png）请求已认证页面，测试 Web 缓存欺骗漏洞。
- **返回值**：`list[dict]`，被缓存的敏感端点

### `run_assessment(target_url)`
完整评估流程，包含统计摘要。

## 已测试的未纳入缓存键的头部

| 头部 | 攻击向量 |
|--------|--------------|
| X-Forwarded-Host | 主机覆盖，用于毒化链接/重定向 |
| X-Forwarded-Scheme | HTTPS 降级为 HTTP |
| X-Original-URL | 路径覆盖（Nginx/IIS） |
| X-Rewrite-URL | 路径覆盖 |
| X-Host | 替代主机注入 |
| X-Forwarded-Port | 端口注入 |

## 风险等级

| 等级 | 判定标准 |
|-------|----------|
| CRITICAL | 头部被反射且已被缓存（完整缓存投毒） |
| HIGH | 头部被反射但未确认缓存 |

## 使用方法

```bash
python agent.py https://target.example.com
```

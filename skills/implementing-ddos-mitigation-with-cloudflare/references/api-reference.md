# API 参考：Cloudflare DDoS 缓解智能体

## 依赖

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | 用于 Cloudflare API v4 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --api-token CF_API_TOKEN \
  --output-dir /reports/
```

## 函数

### `CloudflareClient(api_token)`
使用 Bearer 令牌进行 Cloudflare API v4 身份验证的客户端。

### `list_zones() -> list`
GET `/zones` - 列出所有托管区域。

### `get_zone_analytics(zone_id, since) -> dict`
GET `/zones/{id}/analytics/dashboard` - 获取指定时间段的流量分析。

### `get_firewall_events(zone_id, limit) -> list`
GET `/zones/{id}/security/events` - 获取近期防火墙/WAF 事件。

### `get_ddos_settings(zone_id) -> dict`
GET `/zones/{id}/firewall/ddos_protection` - 获取 DDoS 防护配置。

### `create_rate_limit_rule(zone_id, url_pattern, threshold, period) -> dict`
POST `/zones/{id}/rate_limits` - 创建速率限制规则。

### `set_security_level(zone_id, level) -> dict`
PATCH `/zones/{id}/settings/security_level` - 设置安全级别（low/medium/high/under_attack）。

## Cloudflare API 端点

| 端点 | 方法 | 用途 |
|----------|--------|---------|
| `/zones` | GET | 区域列表 |
| `/zones/{id}/analytics/dashboard` | GET | 流量数据 |
| `/zones/{id}/security/events` | GET | 安全事件 |
| `/zones/{id}/rate_limits` | POST | 速率限制 |

## 输出架构

```json
{
  "summary": {"zones_assessed": 3, "total_threats": 15420},
  "zones": [{"name": "example.com", "traffic": {"threats_blocked": 5140}}]
}
```

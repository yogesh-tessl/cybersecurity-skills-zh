# API 参考：urlscan.io URL 分析

## 基础 URL
```
https://urlscan.io/api/v1
```

## 认证
```
API-Key: YOUR_API_KEY
```

## 提交扫描
```
POST /scan/
```
```json
{"url": "https://example.com", "visibility": "private"}
```
| 字段 | 值 | 描述 |
|-------|--------|-------------|
| `url` | URL 字符串 | 要扫描的 URL |
| `visibility` | public/unlisted/private | 扫描可见性 |

响应：`{"uuid": "...", "result": "https://urlscan.io/result/UUID/", "api": "..."}`

## 获取结果
```
GET /result/{uuid}/
```
扫描中返回 404，完成后返回 200。

## 搜索
```
GET /search/?q=domain:example.com&size=100
```
查询字段：`domain:`、`ip:`、`server:`、`country:`、`filename:`、`hash:`

## 结果结构
| 字段 | 描述 |
|-------|-------------|
| `page.url` | 重定向后的最终 URL |
| `page.domain` | 域名 |
| `page.ip` | 解析的 IP |
| `page.country` | 服务器所在国家 |
| `page.status` | HTTP 状态码 |
| `page.title` | 页面标题 |
| `page.server` | Server 响应头 |
| `page.tlsIssuer` | TLS 证书签发者 |
| `verdicts.overall.malicious` | 是否恶意（布尔值） |
| `verdicts.overall.score` | 风险评分（0-100） |
| `lists.ips` | 已联系的 IP 列表 |
| `lists.certificates` | 观察到的 TLS 证书 |
| `stats.resourceStats` | 资源类型统计 |

## 截图
```
GET /screenshots/{uuid}.png
```

## DOM 快照
```
GET /dom/{uuid}/
```

## 速率限制
- 免费层：每天 100 次扫描，每天 1000 次搜索
- 付费层：根据套餐有更高限制

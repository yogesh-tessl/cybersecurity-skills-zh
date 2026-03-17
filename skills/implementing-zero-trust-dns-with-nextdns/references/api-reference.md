# API 参考：使用 NextDNS 实施零信任 DNS

## NextDNS REST API

### 认证
```
请求头：X-Api-Key: <your-api-key>
基础 URL：https://api.nextdns.io
```

### 配置文件端点
| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/profiles/{id}` | 获取配置文件设置 |
| GET | `/profiles/{id}/security` | 获取安全功能设置 |
| GET | `/profiles/{id}/denylist` | 获取阻断域名列表 |
| GET | `/profiles/{id}/allowlist` | 获取允许域名列表 |
| GET | `/profiles/{id}/logs` | 获取 DNS 查询日志 |
| GET | `/profiles/{id}/analytics/status` | 查询量分析 |
| GET | `/profiles/{id}/analytics/domains` | 热门查询域名 |
| GET | `/profiles/{id}/analytics/blockedReasons` | 阻断原因分布 |

### 安全功能键
| 键 | 功能 |
|----|------|
| `threatIntelligenceFeeds` | 实时威胁情报阻断 |
| `aiDetection` | AI 威胁检测 |
| `googleSafeBrowsing` | Google Safe Browsing 集成 |
| `cryptojacking` | 加密货币挖矿域名阻断 |
| `dnsRebinding` | DNS 重绑定攻击防护 |
| `idnHomographs` | IDN 同形异义词攻击防护 |
| `typosquatting` | 仿冒域名检测 |
| `dga` | 域名生成算法阻断 |
| `nrd` | 新注册域名阻断 |

### 日志条目字段
| 字段 | 描述 |
|------|------|
| `domain` | 查询的域名 |
| `status` | `allowed`、`blocked` 或 `default` |
| `reasons` | 阻断原因数组 |
| `clientIp` | 请求客户端 IP |
| `timestamp` | 查询时间戳（ISO 8601）|

## 参考资料
- NextDNS API：https://nextdns.github.io/api/
- NextDNS 安全：https://nextdns.io/security

# 历史数据服务器攻击检测 — API 参考

## 常用历史数据服务器平台

| 平台 | 厂商 | 默认端口 |
|----------|--------|-------------|
| PI Data Archive | OSIsoft/AVEVA | 5457 |
| PI Web API | OSIsoft/AVEVA | 443/5459 |
| Wonderware Historian | AVEVA | 1433 (SQL) |
| FactoryTalk Historian | Rockwell | 1433 (SQL) |
| Ignition Gateway | Inductive Automation | 8088 |
| iFIX Historian | GE Digital | 5051 |

## OSIsoft PI Web API 端点

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/piwebapi/system` | 系统信息和版本 |
| GET | `/piwebapi/points` | 列出PI数据点 |
| GET | `/piwebapi/streams/{webId}/value` | 获取当前点值 |
| GET | `/piwebapi/streams/{webId}/recorded` | 获取历史记录值 |
| GET | `/piwebapi/dataservers` | 列出已配置的数据服务器 |

## Ignition 网关端点

| 端点 | 描述 |
|----------|-------------|
| `/StatusPing` | 网关健康检查 |
| `/system/gwinfo` | 网关系统信息 |
| `/system/webdev` | Web开发模块 |
| `/main/web/status` | 网关状态页面 |

## 攻击指标

| 指标 | 描述 | 严重级别 |
|-----------|-------------|----------|
| 匿名API访问 | PI Web API无需认证即可访问 | 严重 |
| 批量数据读取 | 单次会话读取超过10,000个点 | 严重 |
| 暴力破解登录 | 同一IP超过5次登录失败 | 高 |
| 暴露的网关信息 | Ignition/PI信息页面可公开访问 | 高 |
| 历史数据库SQL注入 | 直接向历史数据库后端发送SQL查询 | 严重 |

## 外部参考

- [OSIsoft PI Web API 参考文档](https://docs.aveva.com/bundle/pi-web-api-reference)
- [Ignition 网关 API](https://docs.inductiveautomation.com/docs/8.1/platform/gateway)
- [CISA ICS-CERT: 历史数据服务器安全](https://www.cisa.gov/ics)
- [NIST SP 800-82 修订版3](https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final)

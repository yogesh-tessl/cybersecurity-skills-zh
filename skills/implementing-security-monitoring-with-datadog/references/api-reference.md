# API 参考：使用 Datadog 实施安全监控

## Datadog 安全监控 API

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/v2/security_monitoring/rules` | GET | 列出所有检测规则 |
| `/api/v2/security_monitoring/rules` | POST | 创建检测规则 |
| `/api/v2/security_monitoring/rules/{id}` | GET | 获取规则详情 |
| `/api/v2/security_monitoring/signals/search` | POST | 搜索安全信号 |
| `/api/v2/security_monitoring/signals/{id}` | GET | 获取信号详情 |
| `/api/v2/security_monitoring/signals/{id}/assignee` | PATCH | 更新信号负责人 |
| `/api/v2/security_monitoring/signals/{id}/state` | PATCH | 更新信号状态 |
| `/api/v1/logs/config/pipelines` | GET | 列出日志管道 |
| `/api/v1/logs/config/indexes` | GET | 列出日志索引 |
| `/api/v1/monitor` | GET | 列出所有监控器 |

## 身份验证

```bash
# 所有请求都需要两个密钥
curl -X GET "https://api.datadoghq.com/api/v2/security_monitoring/rules" \
  -H "DD-API-KEY: ${DD_API_KEY}" \
  -H "DD-APPLICATION-KEY: ${DD_APP_KEY}"
```

## Python SDK（datadog-api-client）

```python
from datadog_api_client import Configuration, ApiClient
from datadog_api_client.v2.api.security_monitoring_api import SecurityMonitoringApi

configuration = Configuration()
# 密钥自动从环境变量 DD_API_KEY 和 DD_APP_KEY 读取

with ApiClient(configuration) as api_client:
    api = SecurityMonitoringApi(api_client)
    rules = api.list_security_monitoring_rules()
    signals = api.search_security_monitoring_signals(
        body={"filter": {"query": "status:critical", "from": "now-24h", "to": "now"}}
    )
```

## 检测规则类型

| 类型 | 来源 | 用途 |
|------|------|------|
| 日志检测 | 摄取的日志 | SIEM 关联规则 |
| 云配置 | 云账户 | CSPM 合规检查 |
| 基础设施配置 | Agent 主机 | 主机安全态势 |
| 应用安全 | APM 追踪 | WAF 和攻击检测 |
| 信号关联 | 安全信号 | 多信号链接 |

## 信号严重性级别

| 严重性 | 分诊优先级 | 示例 |
|--------|----------|------|
| CRITICAL | 立即处理 | 检测到主动利用 |
| HIGH | < 4 小时 | 凭据泄露 |
| MEDIUM | < 24 小时 | 策略违规 |
| LOW | 下次审查周期 | 信息性异常 |
| INFO | 无需处理 | 审计记录 |

## 日志源集成

```yaml
# datadog.yaml agent 配置
logs_enabled: true
logs_config:
  container_collect_all: true

# 安全相关日志源
# conf.d/auth.d/conf.yaml
logs:
  - type: file
    path: /var/log/auth.log
    service: sshd
    source: syslog
    tags: ["security:authentication"]
```

## Cloud SIEM 规则查询语法

```
# 单个 IP 的 SSH 登录失败
source:syslog service:sshd @evt.outcome:failure | count by @network.client.ip > 10

# AWS root 账户使用
source:cloudtrail @userIdentity.type:Root @evt.name:ConsoleLogin

# Kubernetes 特权容器
source:kubernetes @objectRef.resource:pods @requestObject.spec.containers.securityContext.privileged:true
```

### 参考资料

- Datadog 安全监控 API: https://docs.datadoghq.com/api/latest/security-monitoring/
- Datadog Cloud SIEM: https://docs.datadoghq.com/security/cloud_siem/
- 检测规则: https://docs.datadoghq.com/security/detection_rules/
- datadog-api-client-python: https://github.com/DataDog/datadog-api-client-python

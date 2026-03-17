# API 参考：使用 Canarytoken 实施欺骗式检测

## 使用的库
- **requests**：Thinkst Canary Console REST API 的 HTTP 客户端
- **json**：审计报告的 JSON 序列化

## CLI 接口

```
python agent.py --console abc123 --auth-token TOKEN ping
python agent.py --console abc123 --auth-token TOKEN list
python agent.py --console abc123 --auth-token TOKEN alerts
python agent.py --console abc123 --auth-token TOKEN create --kind http --memo "Web server token"
python agent.py --console abc123 --auth-token TOKEN create --kind dns --memo "DNS honeypot"
python agent.py --console abc123 --auth-token TOKEN coverage
python agent.py --console abc123 --auth-token TOKEN full
```

## 核心函数

### `CanaryClient(console_domain, auth_token)` — API 客户端
基础 URL：`https://{console_domain}.canary.tools/api/v1`
认证：每个请求均携带 `auth_token` 参数。

### `create_token(kind, memo, **kwargs)` — 创建 Canarytoken
POST `/canarytoken/create`，携带 `kind`、`memo`、`auth_token`。
doc-msword 类型：通过多部分表单上传文件，MIME 类型为 `application/vnd.openxmlformats-officedocument.wordprocessingml.document`。

### `list_tokens()` — 列出所有已部署的 token
GET `/canarytokens/fetch`。返回包含 kind、memo、url、enabled 字段的 token 数组。

### `get_alerts(newer_than)` — 获取触发的 token 告警
GET `/incidents/all`。支持 `newer_than` 时间戳过滤。
返回 src_host（来源 IP）、description、timestamp、acknowledged 状态。

### `ack_alert(incident_id)` — 确认告警
POST `/incident/acknowledge`，携带事件 ID。

### `audit_token_coverage(client)` — 覆盖率分析
计算：按类型统计 token 数量、已触发与未触发比例、缺失的 token 类型、已部署 TOKEN_KINDS 的覆盖率百分比。

### `full_audit(client)` — 综合欺骗审计

## Canary Console API 端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/ping` | GET | 测试 API 连通性 |
| `/canarytoken/create` | POST | 创建新 token |
| `/canarytokens/fetch` | GET | 列出所有 token |
| `/canarytoken/fetch` | GET | 获取指定 token |
| `/canarytoken/delete` | POST | 删除 token |
| `/incidents/all` | GET | 获取所有告警 |
| `/canarytoken/incidents` | GET | 获取指定 token 的告警 |
| `/incident/acknowledge` | POST | 确认告警 |

## 支持的 Token 类型

| 类型 | 描述 |
|------|------|
| http | Web 蜜罐 — HTTP 请求触发 |
| dns | DNS token — DNS 解析触发 |
| doc-msword | 内嵌信标的 MS Word 文档 |
| pdf-acrobat-reader | 内嵌信标的 PDF |
| aws-id | 伪造的 AWS API 密钥对 |
| web-image | 带追踪像素的图片 |
| cloned-web | 克隆网站检测 |
| qr-code | 带追踪 URL 的 QR 码 |
| sensitive-cmd | 命令执行触发 |
| windows-dir | Windows 文件夹打开检测 |

## 依赖项
- `requests` >= 2.28.0
- 需要 Thinkst Canary Console 账户及 API auth token

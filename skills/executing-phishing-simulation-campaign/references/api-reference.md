# API 参考：钓鱼模拟活动 Agent

## 依赖项

| 库 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | GoPhish REST API 的 HTTP 客户端 |

## CLI 用法

```bash
# 列出活动
python scripts/agent.py --gophish-url https://gophish.lab:3333 --api-key KEY --action list

# 获取活动结果
python scripts/agent.py --gophish-url https://gophish.lab:3333 --api-key KEY \
  --action results --campaign-id 1 --output report.json
```

## GoPhishClient 类

### `__init__(base_url, api_key, verify_ssl=False)`
使用 Bearer token 认证初始化 GoPhish API 会话。

### `create_sending_profile(name, smtp_from, host, username, password) -> dict`
创建 SMTP 发送配置文件。GoPhish API：`POST /api/smtp/`。

### `create_email_template(name, subject, html_body, text_body) -> dict`
创建启用凭据捕获的钓鱼邮件模板。API：`POST /api/templates/`。

### `create_landing_page(name, html, capture_creds, redirect_url) -> dict`
创建凭据收集落地页。API：`POST /api/pages/`。

### `import_targets(group_name, targets) -> dict`
将目标列表导入为 GoPhish 组。每个目标格式：`{email, first_name, last_name, position}`。

### `launch_campaign(name, template_id, page_id, smtp_id, group_ids, url) -> dict`
启动钓鱼活动。API：`POST /api/campaigns/`。

### `get_campaign_results(campaign_id) -> dict`
获取活动时间线和每个目标的结果。API：`GET /api/campaigns/{id}/results`。

## `compute_metrics(results) -> dict`
从活动时间线事件计算点击率、提交率和举报率。

## GoPhish API 端点

| 端点 | 方法 | 用途 |
|----------|--------|---------|
| `/api/campaigns/` | GET/POST | 列出或创建活动 |
| `/api/campaigns/{id}/results` | GET | 带时间线的活动结果 |
| `/api/templates/` | POST | 创建邮件模板 |
| `/api/pages/` | POST | 创建落地页 |
| `/api/smtp/` | POST | 创建 SMTP 配置文件 |
| `/api/groups/` | POST | 创建目标组 |

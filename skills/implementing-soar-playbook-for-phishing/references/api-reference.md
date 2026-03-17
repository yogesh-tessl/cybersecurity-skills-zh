# SOAR 钓鱼剧本 API 参考

## Splunk SOAR REST API

### 认证
所有请求需携带 `ph-auth-token` 请求头：
```
ph-auth-token: <your-api-token>
```

### 创建容器（事件）
```
POST /rest/container
```
```json
{
  "name": "Phishing: Suspicious invoice email",
  "description": "User reported phishing email",
  "label": "phishing",
  "severity": "high",
  "status": "new",
  "sensitivity": "amber",
  "owner_id": 1,
  "tags": ["phishing", "email"]
}
```
响应：`{"success": true, "id": 1542}`

### 创建制品
```
POST /rest/artifact
```
```json
{
  "container_id": 1542,
  "name": "Sender Email",
  "label": "email",
  "type": "email",
  "severity": "high",
  "cef": {
    "fromAddress": "attacker@evil.com",
    "toAddress": "victim@company.com",
    "emailSubject": "Urgent Invoice #9921",
    "sourceAddress": "198.51.100.23",
    "requestURL": "https://evil-phish.com/login"
  },
  "run_automation": true
}
```
响应：`{"success": true, "id": 8834}`

### 触发剧本
```
POST /rest/playbook_run
```
```json
{
  "container_id": 1542,
  "playbook_id": "local/phishing_investigate",
  "scope": "new",
  "run": true
}
```

### 列出动作运行记录
```
GET /rest/action_run?_filter_container=1542&page_size=100
```

### 获取容器详情
```
GET /rest/container/{container_id}
GET /rest/container/{container_id}/artifacts
GET /rest/container/{container_id}/actions
```

### 更新容器状态
```
POST /rest/container/{container_id}
```
```json
{"status": "closed", "close_reason": "resolved"}
```

## XSOAR（Cortex XSOAR）API 对比

### 创建事件
```
POST /incident
```
```json
{
  "name": "Phishing Report",
  "type": "Phishing",
  "severity": 3,
  "labels": [
    {"type": "Email/from", "value": "attacker@evil.com"},
    {"type": "Email/subject", "value": "Urgent Invoice"}
  ]
}
```

### 在事件上运行剧本
```
POST /incident/investigate
```
```json
{"id": "1542", "playbookId": "phishing_investigation"}
```

## 常见钓鱼剧本动作

| 动作 | 应用 | 描述 |
|------|-----|------|
| `url reputation` | VirusTotal | 通过 VT 数据库检查 URL 信誉 |
| `domain reputation` | VirusTotal | 检查发件人域名信誉 |
| `ip reputation` | AbuseIPDB | 检查来源 IP 信誉 |
| `whois domain` | WHOIS | 域名注册信息查询 |
| `detonate url` | URLScan.io | 沙箱 URL 引爆分析 |
| `get email headers` | IMAP | 获取完整邮件头 |
| `block sender` | Exchange | 在邮件网关封锁发件人 |
| `quarantine email` | O365 | 从所有邮箱中删除邮件 |

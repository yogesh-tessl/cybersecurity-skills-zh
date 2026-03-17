# API 参考：APT SIEM 关联规则

## Splunk REST API

### 身份验证
```
POST /services/auth/login
Body: username=<user>&password=<pass>
Returns: { "sessionKey": "<token>" }
Header: Authorization: Splunk <sessionKey>
```

### 已保存搜索（关联规则）
```
POST /services/saved/searches
Parameters: name, search, cron_schedule, dispatch.earliest_time,
  dispatch.latest_time, alert.severity, action.notable (1=启用),
  action.notable.param.severity, action.notable.param.security_domain
GET /services/saved/searches?output_mode=json&count=0
```

### 搜索作业
```
POST /services/search/jobs
Body: search=<SPL>, earliest_time, latest_time, output_mode=json
Returns: { "sid": "<job_id>" }
GET /services/search/jobs/<sid>?output_mode=json
GET /services/search/jobs/<sid>/results?output_mode=json&count=<n>
```

## Sigma 规则格式（YAML）
```yaml
title: <字符串>
status: experimental|test|stable
logsource:
  product: windows
  service: sysmon|security
detection:
  selection: { EventID: [1,3] }
  condition: selection
level: low|medium|high|critical
tags: [attack.t1021.001]
```

## sigma-cli 转换
```bash
sigma convert -t splunk -p sysmon rule.yml
sigma convert -t elastic-eql -p sysmon rule.yml
```

## 横向移动关键 Windows 事件 ID
| 事件 ID | 来源 | 描述 |
|---------|------|------|
| 4624 | Security | 登录事件（Type 3=网络，10=RDP） |
| 4648 | Security | 显式凭据登录 |
| 4688 | Security | 进程创建 |
| 7045 | System | 服务安装 |
| 1 | Sysmon | 带哈希值的进程创建 |
| 3 | Sysmon | 网络连接 |
| 10 | Sysmon | 进程访问（LSASS） |
| 17/18 | Sysmon | 命名管道创建/连接 |

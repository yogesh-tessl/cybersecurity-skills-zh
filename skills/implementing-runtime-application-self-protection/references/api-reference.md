# API 参考：实施运行时应用自我保护

## OpenRASP 部署

```bash
# Java agent 附加（Tomcat）
export CATALINA_OPTS="-javaagent:/opt/rasp/rasp.jar"

# Spring Boot
java -javaagent:/opt/rasp/rasp.jar -jar app.jar

# 验证代理已加载
curl -s http://localhost:8080/rasp/status
```

## OpenRASP 配置（rasp.yaml）

```yaml
# 检测插件设置
plugin:
  timeout: 100        # 插件执行超时（毫秒）
  maxstack: 100       # 最大捕获的栈帧数

# 阻断 vs 监控模式
block:
  status_code: 302    # 阻断时的 HTTP 状态码
  redirect_url: /blocked.html

# 日志设置
log:
  maxstack: 50
  syslog:
    enable: true
    url: "udp://siem.example.com:514"
    tag: openrasp
```

## 检测钩子点

| 钩子点 | 攻击类型 | OWASP |
|------------|-------------|-------|
| sql_query | SQL 注入 | A03:2021 |
| command_exec | OS 命令注入 | A03:2021 |
| file_open / file_read | 路径遍历 | A01:2021 |
| http_request | SSRF | A10:2021 |
| xml_parse | XXE | A05:2021 |
| deserialize | 不安全反序列化 | A08:2021 |
| response_write | XSS（反射型） | A03:2021 |
| ldap_query | LDAP 注入 | A03:2021 |
| code_eval | 远程代码执行（RCE） | A03:2021 |

## 攻击日志格式（JSON）

```json
{
  "attack_type": "sqli",
  "action": "block",
  "client_ip": "192.168.1.50",
  "request_url": "/api/users?id=1 OR 1=1",
  "attack_params": {"id": "1 OR 1=1"},
  "stack_trace": "com.app.UserDAO.findById(UserDAO.java:42)",
  "plugin_name": "sql_injection",
  "timestamp": "2025-06-15T10:30:00Z"
}
```

## RASP 与 WAF 对比

| 特性 | WAF | RASP |
|---------|-----|------|
| 检测点 | 网络边界 | 应用内部 |
| 上下文 | 仅 HTTP 请求 | 请求 + 执行上下文 |
| 误报率 | 较高 | 接近零 |
| 加密流量 | 需要 TLS 终止 | 直接看到明文 |
| 部署方式 | 网络设备/代理 | 应用库 |

## Python RASP（Flask 中间件示例）

```python
from flask import request, abort
import re

SQL_INJECTION_PATTERN = re.compile(
    r"(\b(union|select|insert|update|delete|drop|alter)\b.*\b(from|into|table|set)\b)",
    re.IGNORECASE
)

@app.before_request
def rasp_check():
    for value in request.values.values():
        if SQL_INJECTION_PATTERN.search(str(value)):
            abort(403, description="RASP：SQL 注入已阻断")
```

### 参考资料

- OpenRASP：https://github.com/baidu/openrasp
- OWASP RASP：https://owasp.org/www-community/Runtime_Application_Self-Protection
- NIST AppSec：https://csrc.nist.gov/publications/detail/sp/800-95/final

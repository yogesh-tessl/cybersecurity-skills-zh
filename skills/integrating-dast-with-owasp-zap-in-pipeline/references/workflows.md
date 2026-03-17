# 工作流程参考：在流水线中集成 DAST（动态应用安全测试）与 OWASP ZAP

## DAST 流水线集成

```
构建并部署至预发布环境
       │
       ▼
┌──────────────────┐
│ 健康检查          │
│（等待就绪）       │
└──────┬───────────┘
       │
       ├──────────────┐
       ▼              ▼
┌───────────┐  ┌───────────┐
│ ZAP       │  │ ZAP API   │
│ 基线扫描  │  │ 扫描      │
│           │  │（OpenAPI）│
└─────┬─────┘  └─────┬─────┘
      │               │
      └───────┬───────┘
              ▼
       ┌──────────────┐
       │ 报告生成      │
       │ + 上传        │
       └──────┬───────┘
              │
       ┌──────┴──────┐
       ▼             ▼
     通过          失败
     部署至        阻止 +
     生产环境      告警
```

## ZAP 扫描类型对比

| 扫描类型 | 时长 | 覆盖范围 | 适合 CI/CD | 主动攻击 |
|-----------|----------|----------|----------------|----------------|
| 基线扫描 | 2-5 分钟 | 仅被动 | 是 | 否 |
| 完整扫描 | 30-120 分钟 | 全面 | 定时执行 | 是 |
| API 扫描 | 5-15 分钟 | API 端点 | 是 | 是 |

## ZAP Docker 命令

```bash
# 基线扫描（被动）
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-baseline.py -t http://target:8080 \
  -r report.html -J report.json -c rules.tsv

# 完整扫描（主动）
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-full-scan.py -t http://target:8080 \
  -r report.html -J report.json -c rules.tsv -T 60

# API 扫描（OpenAPI）
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-api-scan.py -t http://target:8080/openapi.json \
  -f openapi -r report.html -J report.json
```

## 认证扫描配置

```yaml
# zap-auth-config.yaml
authentication:
  method: form
  loginUrl: http://target:8080/login
  parameters:
    username: testuser
    password: testpass123
  loggedInIndicator: "\\QWelcome\\E"
  loggedOutIndicator: "\\QSign In\\E"

context:
  name: "auth-context"
  include:
    - "http://target:8080/.*"
  exclude:
    - "http://target:8080/logout"
    - "http://target:8080/static/.*"
```

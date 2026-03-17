# API 参考：GitLab CI DevSecOps 流水线

## GitLab 安全模板
| 模板 | 阶段 |
|----------|-------|
| `Security/SAST.gitlab-ci.yml` | 静态分析 |
| `Security/DAST.gitlab-ci.yml` | 动态测试 |
| `Security/Dependency-Scanning.gitlab-ci.yml` | 依赖审计 |
| `Security/Container-Scanning.gitlab-ci.yml` | 容器扫描 |
| `Security/Secret-Detection.gitlab-ci.yml` | 密钥检测 |
| `Security/IaC-Scanning.gitlab-ci.yml` | 基础设施即代码（IaC）安全 |

## .gitlab-ci.yml 结构
```yaml
include:
  - template: Security/SAST.gitlab-ci.yml
  - template: Security/Secret-Detection.gitlab-ci.yml
stages:
  - build
  - test
  - security
  - deploy
variables:
  SECURE_LOG_LEVEL: info
```

## GitLab CI Lint API
```
POST /api/v4/projects/:id/ci/lint
PRIVATE-TOKEN: your-token
Body: {"content": "yaml-string"}
```

## 安全变量
| 变量 | 描述 |
|----------|-------------|
| `SAST_DEFAULT_ANALYZERS` | 以逗号分隔的分析器列表 |
| `SAST_EXCLUDED_ANALYZERS` | 要跳过的分析器 |
| `CS_IMAGE` | 要扫描的容器镜像 |
| `DAST_WEBSITE` | DAST 目标 URL |
| `SECRET_DETECTION_HISTORIC_SCAN` | 扫描完整历史记录 |

## 漏洞报告 API
```
GET /api/v4/projects/:id/vulnerability_findings
```

## 安全扫描工具
| 工具 | 类型 | 语言 |
|------|------|----------|
| Semgrep | SAST | 多语言 |
| Bandit | SAST | Python |
| Trivy | 容器 | 容器镜像 |
| Gitleaks | 密钥 | Git 历史 |
| KICS | IaC | Terraform/CloudFormation |
| ZAP | DAST | Web 应用程序 |

# API 参考：在 CI/CD 中使用 Trivy 扫描容器

## Trivy CLI 命令

| 命令 | 说明 |
|---------|-------------|
| `trivy image <ref>` | 扫描容器镜像中的漏洞 |
| `trivy config <path>` | 扫描 Dockerfile/IaC 中的错误配置 |
| `trivy fs <path>` | 扫描文件系统中的漏洞 |
| `trivy sbom <file>` | 扫描现有 SBOM 中的漏洞 |
| `trivy image --format sarif` | SARIF 格式输出，用于 GitHub Security |
| `trivy image --format cyclonedx` | CycloneDX SBOM 生成 |
| `trivy image --exit-code 1` | 发现问题时返回非零退出码 |

## 扫描选项

| 标志 | 说明 |
|------|-------------|
| `--severity CRITICAL,HIGH` | 按严重性级别过滤 |
| `--ignore-unfixed` | 跳过没有补丁的 CVE |
| `--scanners vuln,misconfig,secret` | 选择扫描器类型 |
| `--format json/sarif/cyclonedx` | 输出格式 |
| `--exit-code 1` | 发现问题时使流水线失败 |
| `--skip-db-update` | 使用已缓存的漏洞数据库 |
| `--cache-dir <path>` | 设置数据库缓存目录 |

## CI/CD 集成

| 平台 | 方式 |
|----------|--------|
| GitHub Actions | `aquasecurity/trivy-action@v0.28.0` |
| GitLab CI | `aquasec/trivy:latest` Docker 镜像 |
| Jenkins | 流水线脚本中的 Trivy CLI |
| Azure DevOps | Trivy CLI 任务 |

## 质量门禁严重性级别

| 级别 | CVSS 范围 | 默认门禁操作 |
|-------|-----------|-------------------|
| CRITICAL（严重） | 9.0 - 10.0 | 阻止部署 |
| HIGH（高危） | 7.0 - 8.9 | 阻止部署 |
| MEDIUM（中危） | 4.0 - 6.9 | 警告 |
| LOW（低危） | 0.1 - 3.9 | 允许 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `subprocess` | stdlib | 执行 trivy CLI |
| `json` | stdlib | 解析扫描结果 |
| `pathlib` | stdlib | 输出文件管理 |

## 参考资料

- Trivy 文档：https://trivy.dev/docs/
- Trivy GitHub Action：https://github.com/aquasecurity/trivy-action
- Trivy GitHub：https://github.com/aquasecurity/trivy

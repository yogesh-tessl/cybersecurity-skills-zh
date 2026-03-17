# API 参考：使用 Trivy 扫描 Docker 镜像

## Trivy 扫描器类型

| 扫描器 | 参数 | 检测内容 |
|---------|------|---------|
| 漏洞 | `--scanners vuln` | 操作系统软件包和库中的 CVE |
| 错误配置 | `--scanners misconfig` | Dockerfile/K8s 错误配置 |
| 密钥 | `--scanners secret` | 硬编码密码、API 密钥 |
| 许可证 | `--scanners license` | 许可证合规问题 |

## 核心命令

| 命令 | 描述 |
|---------|-------------|
| `trivy image <ref>` | 扫描 Docker 镜像 |
| `trivy image --input <tar>` | 扫描已保存的 tar 存档 |
| `trivy image --format json` | JSON 格式输出 |
| `trivy image --format sarif` | SARIF 格式（用于 GitHub Security） |
| `trivy image --format cyclonedx` | CycloneDX SBOM |
| `trivy image --format spdx-json` | SPDX SBOM |
| `trivy image --exit-code 1 --severity CRITICAL` | 发现严重漏洞时失败 |
| `trivy image --list-all-pkgs` | 列出所有检测到的软件包 |

## 漏洞数据库来源

| 来源 | 覆盖范围 |
|--------|----------|
| NVD | 所有生态系统 |
| GitHub Advisory Database | 开源软件包 |
| Alpine SecDB | Alpine Linux |
| Debian Security Tracker | Debian 软件包 |
| Red Hat Security Data | RHEL/CentOS |
| Ubuntu CVE Tracker | Ubuntu 软件包 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `subprocess` | 标准库 | 执行 trivy CLI |
| `json` | 标准库 | 解析扫描结果 |
| `pathlib` | 标准库 | 文件路径处理 |

## 参考资料

- Trivy 文档：https://trivy.dev/docs/
- Trivy GitHub：https://github.com/aquasecurity/trivy
- Aqua Security：https://www.aquasec.com/products/trivy/

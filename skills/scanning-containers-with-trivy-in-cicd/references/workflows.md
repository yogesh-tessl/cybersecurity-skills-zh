# 工作流程参考：在 CI/CD 中使用 Trivy 扫描容器

## 容器安全扫描流水线

```
源码推送
       │
       ▼
┌──────────────────┐
│ 构建 Docker      │
│ 镜像             │
└──────┬───────────┘
       │
       ├──────────────────────┐
       ▼                      ▼
┌──────────────┐    ┌──────────────┐
│ Trivy 镜像   │    │ Trivy 配置   │
│ 漏洞扫描     │    │ 错误配置扫描 │
└──────┬───────┘    └──────┬───────┘
       │                    │
       ▼                    ▼
┌──────────────┐    ┌──────────────┐
│ SARIF/JSON   │    │ 表格/JSON    │
│ 输出         │    │ 输出         │
└──────┬───────┘    └──────┬───────┘
       │                    │
       └──────────┬─────────┘
                  ▼
       ┌──────────────────┐
       │ 质量门禁         │
       │ 评估             │
       └──────┬───────────┘
              │
    ┌─────────┴──────────┐
    ▼                    ▼
 通过：推送到           失败：阻止
 镜像仓库并打标签       + 告警团队
       │
       ▼
┌──────────────┐
│ 生成         │
│ SBOM + 签名  │
└──────────────┘
```

## Trivy 扫描类型参考

### 镜像扫描
```bash
# 完整扫描（操作系统 + 语言包）
trivy image --severity CRITICAL,HIGH --exit-code 1 myimage:tag

# 仅扫描操作系统包
trivy image --vuln-type os myimage:tag

# 仅扫描特定语言包
trivy image --vuln-type library myimage:tag

# 从 Docker 归档扫描
trivy image --input image.tar
```

### 文件系统扫描
```bash
# 扫描项目目录中的易受攻击依赖
trivy fs --severity HIGH,CRITICAL /path/to/project

# 扫描特定锁定文件
trivy fs --severity HIGH,CRITICAL requirements.txt
```

### 代码仓库扫描
```bash
# 扫描远程 git 仓库
trivy repo https://github.com/org/repo

# 扫描特定分支
trivy repo --branch develop https://github.com/org/repo
```

### 配置扫描
```bash
# 扫描 Dockerfile 和 Kubernetes 清单文件
trivy config .

# 扫描 Terraform 文件
trivy config --tf-vars terraform.tfvars ./terraform/

# 扫描 Helm chart
trivy config ./charts/myapp/
```

## 输出格式选项

| 格式 | 适用场景 | 标志 |
|------|---------|------|
| table | 终端人类可读输出 | `--format table` |
| json | 程序化处理和存储 | `--format json` |
| sarif | 上传到 GitHub 安全标签 | `--format sarif` |
| cyclonedx | SBOM 生成（CycloneDX）| `--format cyclonedx` |
| spdx-json | SBOM 生成（SPDX）| `--format spdx-json` |
| template | 自定义报告格式 | `--format template --template @template.tpl` |
| cosign-vuln | Cosign 声明格式 | `--format cosign-vuln` |

## 严重级别阈值矩阵

| 环境 | 阻止条件 | 忽略未修复 | 原因 |
|------|---------|-----------|------|
| 开发 | CRITICAL | 是 | 快速反馈，聚焦最严重问题 |
| 预发（Staging）| CRITICAL、HIGH | 是 | 在生产前发现更多问题 |
| 生产 | CRITICAL、HIGH | 否 | 完整可见性，包括未修复 CVE |
| 合规 | 全部 | 否 | 需要完整审计记录 |

## 数据库管理

### 数据库更新策略
```bash
# 仅下载数据库（用于缓存）
trivy image --download-db-only --cache-dir /shared/trivy-cache

# 跳过数据库更新（使用缓存）
trivy image --skip-db-update --cache-dir /shared/trivy-cache myimage:tag

# 用于 JAR 扫描的 Java 数据库
trivy image --download-java-db-only --cache-dir /shared/trivy-cache
```

### 缓存位置
- 默认：`~/.cache/trivy/`
- CI 覆盖：`TRIVY_CACHE_DIR=/tmp/trivy-cache`
- GitHub Actions：使用 `actions/cache`，以日期为 key

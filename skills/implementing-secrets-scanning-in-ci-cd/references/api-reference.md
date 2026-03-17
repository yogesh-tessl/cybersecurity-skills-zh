# 机密扫描 API 参考

## Gitleaks CLI

### 子命令
```bash
gitleaks git    # 扫描 git 仓库
gitleaks dir    # 扫描目录或文件
gitleaks stdin  # 从 stdin 检测机密
```

### 主要标志
| 标志 | 描述 |
|------|------|
| `--source, -s` | 源目录或仓库路径 |
| `--config, -c` | .gitleaks.toml 配置文件路径 |
| `--report-format, -f` | 输出格式：json、csv、junit、sarif、template |
| `--report-path, -r` | 写入报告的文件路径 |
| `--exit-code` | 发现泄露时的退出代码（默认：1） |
| `--redact` | 从输出中编辑机密（0-100%，默认：100） |
| `--baseline-path, -b` | 基线报告路径，用于忽略已知发现 |
| `--no-banner` | 禁止显示横幅输出 |
| `--verbose, -v` | 显示详细扫描信息 |
| `--log-level, -l` | 日志级别：trace、debug、info、warn、error、fatal |
| `--max-target-megabytes` | 跳过大于指定 MB 的文件 |
| `--enable-rule` | 仅启用特定规则 ID |
| `--gitleaks-ignore-path, -i` | .gitleaksignore 文件路径 |

### 预提交钩子
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
```

### 保护暂存文件
```bash
gitleaks protect --staged --report-format json --report-path staged-report.json
```

## TruffleHog CLI

### 子命令
```bash
trufflehog git <repo-url>            # 扫描 git 仓库
trufflehog filesystem <path>         # 扫描本地文件系统
trufflehog github --org=<org>        # 扫描 GitHub 组织
trufflehog gitlab --token=<token>    # 扫描 GitLab 实例
trufflehog s3 --bucket=<name>        # 扫描 S3 存储桶
trufflehog docker --image=<img>      # 扫描 Docker 镜像
```

### 主要标志
| 标志 | 描述 |
|------|------|
| `--json, -j` | 以 JSON 格式输出（每行一个对象） |
| `--no-verification` | 跳过实时机密验证 |
| `--concurrency` | 并发工作进程数（默认：20） |
| `--results` | 过滤器：verified、unknown、unverified、filtered_unverified |
| `--force-skip-binaries` | 扫描时跳过二进制文件 |
| `--force-skip-archives` | 扫描时跳过归档文件 |
| `--include-paths` | 包含路径模式的文件路径 |
| `--exclude-paths` | 排除路径模式的文件路径 |
| `--log-level` | 详细程度：0（info）到 5（trace） |

## GitHub 机密扫描 API

### 列出告警
```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://api.github.com/repos/{owner}/{repo}/secret-scanning/alerts
```

### 更新告警状态
```bash
curl -X PATCH \
  -H "Authorization: Bearer $TOKEN" \
  https://api.github.com/repos/{owner}/{repo}/secret-scanning/alerts/{alert_number} \
  -d '{"state": "resolved", "resolution": "revoked"}'
```

## GitHub Actions 集成

```yaml
- name: Gitleaks Scan
  uses: gitleaks/gitleaks-action@v2
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

- name: TruffleHog Scan
  uses: trufflesecurity/trufflehog@main
  with:
    extra_args: --results verified,unknown
```

# API 参考：DevSecOps 安全扫描

## Semgrep CLI（SAST 静态应用安全测试）

```bash
# 自动检测规则扫描
semgrep scan --config auto --json /path/to/code

# 使用指定规则集扫描
semgrep scan --config p/owasp-top-ten --json /path/to/code

# 自定义规则文件
semgrep scan --config my_rules.yaml --json /path/to/code

# 输出 SARIF 格式（用于 GitHub 集成）
semgrep scan --config auto --sarif -o results.sarif /path/to/code
```

## Trivy CLI（SCA / 容器扫描）

```bash
# 扫描容器镜像
trivy image --format json --quiet nginx:latest

# 扫描文件系统中的漏洞
trivy fs --format json --scanners vuln,secret /path/to/project

# 按严重性过滤扫描
trivy image --severity CRITICAL,HIGH --format json myapp:latest

# 扫描 IaC 文件
trivy config --format json /path/to/terraform/
```

## Gitleaks CLI（密钥检测）

```bash
# 检测 git 仓库中的密钥泄露
gitleaks detect --source /path/to/repo --report-format json --report-path report.json

# 扫描指定提交范围
gitleaks detect --source . --log-opts="HEAD~10..HEAD" --report-format json

# 保护模式（pre-commit 钩子）
gitleaks protect --staged --report-format json
```

## CI/CD 流水线门禁逻辑

| 严重性 | 退出码 | 动作 |
|--------|--------|------|
| CRITICAL | 1（失败）| 阻止合并/部署 |
| HIGH | 1（失败）| 阻止合并/部署 |
| MEDIUM | 0（警告）| 在 PR 评论中警告 |
| LOW | 0（通过）| 仅作信息记录 |

## JSON 输出 Schema（Semgrep）

| 字段 | 描述 |
|------|------|
| results[].check_id | 规则标识符 |
| results[].extra.severity | ERROR、WARNING、INFO |
| results[].path | 受影响文件路径 |
| results[].start.line | 行号 |
| results[].extra.message | 发现描述 |

## JSON 输出 Schema（Trivy）

| 字段 | 描述 |
|------|------|
| Results[].Target | 扫描目标名称 |
| Results[].Vulnerabilities[].VulnerabilityID | CVE 标识符 |
| Results[].Vulnerabilities[].Severity | CRITICAL/HIGH/MEDIUM/LOW |
| Results[].Vulnerabilities[].FixedVersion | 已修复的版本 |

# API 参考：GitHub Actions 管道中的 SAST

## Semgrep CLI

### 安装
```bash
pip install semgrep
```

### 扫描命令
```bash
semgrep scan --config auto --json .           # 自动检测规则
semgrep scan --config p/owasp-top-ten --json . # OWASP 规则
semgrep scan --config p/ci --sarif .           # CI 优化规则
```

### JSON 输出结构
```json
{"results": [{"check_id": "rule-id", "path": "file.py",
  "start": {"line": 10}, "extra": {"severity": "ERROR",
  "message": "...", "metadata": {"cwe": ["CWE-89"], "owasp": ["A03"]}}}]}
```

### 严重性级别
| 级别 | 操作 |
|------|------|
| ERROR | 阻止合并 |
| WARNING | 需要审查 |
| INFO | 仅建议 |

## GitHub Actions 集成

### Semgrep Action
```yaml
- uses: returntocorp/semgrep-action@v1
  with:
    config: auto
    generateSarif: "1"
```

### SARIF 上传
```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: semgrep.sarif
```

### SARIF 2.1.0 Schema
| 字段 | 描述 |
|------|------|
| `runs[].tool.driver.name` | 扫描器名称 |
| `runs[].tool.driver.rules` | 规则定义 |
| `runs[].results` | 发现实例 |
| `results[].ruleId` | 匹配规则 ID |
| `results[].level` | `error`、`warning`、`note` |

## 参考资料
- Semgrep: https://semgrep.dev/docs/
- GitHub Code Scanning: https://docs.github.com/en/code-security/code-scanning
- SARIF spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/

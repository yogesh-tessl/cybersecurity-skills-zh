# API 参考：实施 GitHub Advanced Security 代码扫描

## GitHub 代码扫描 API

```bash
# 列出代码扫描告警
gh api /repos/OWNER/REPO/code-scanning/alerts?state=open

# 获取特定告警
gh api /repos/OWNER/REPO/code-scanning/alerts/ALERT_NUMBER

# 列出分析
gh api /repos/OWNER/REPO/code-scanning/analyses

# 上传 SARIF
gh api /repos/OWNER/REPO/code-scanning/sarifs -X POST \
  -f commit_sha=SHA -f ref=refs/heads/main -f sarif=@results.sarif.gz
```

## 机密扫描 API

```bash
# 列出机密告警
gh api /repos/OWNER/REPO/secret-scanning/alerts?state=open

# 更新告警状态
gh api /repos/OWNER/REPO/secret-scanning/alerts/ALERT_NUMBER -X PATCH \
  -f state=resolved -f resolution=revoked
```

## CodeQL 查询套件

| 套件 | 描述 | 误报率 |
|------|------|--------|
| `default` | 高置信度安全 | 低 |
| `security-extended` | 更广泛的安全覆盖 | 中 |
| `security-and-quality` | 安全 + 代码质量 | 较高 |

## CodeQL 工作流（GitHub Actions）

```yaml
- uses: github/codeql-action/init@v3
  with:
    languages: ${{ matrix.language }}
    queries: +security-extended
- uses: github/codeql-action/autobuild@v3
- uses: github/codeql-action/analyze@v3
```

## 支持的语言

| 语言 | 需要构建 | 查询包 |
|------|---------|--------|
| Python | 否 | codeql/python-queries |
| JavaScript/TypeScript | 否 | codeql/javascript-queries |
| Java/Kotlin | 是 | codeql/java-queries |
| C/C++ | 是 | codeql/cpp-queries |
| C# | 是 | codeql/csharp-queries |
| Go | 是 | codeql/go-queries |
| Ruby | 否 | codeql/ruby-queries |
| Swift | 是 | codeql/swift-queries |

### 参考资料

- GHAS 文档：https://docs.github.com/en/code-security/code-scanning
- CodeQL：https://codeql.github.com/docs/
- CodeQL 查询：https://github.com/github/codeql
- SARIF 规范：https://sarifweb.azurewebsites.net/

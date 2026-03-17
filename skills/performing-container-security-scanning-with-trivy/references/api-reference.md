# API 参考：使用 Trivy 执行容器安全扫描

## Trivy CLI 命令

```bash
# 对镜像进行漏洞 + 密钥扫描
trivy image --severity CRITICAL,HIGH nginx:latest

# JSON 格式输出用于 CI/CD 集成
trivy image --format json --output results.json alpine:3.18

# 启用所有扫描器
trivy image --scanners vuln,misconfig,secret,license myregistry.io/app:v1.2

# 扫描 Dockerfile/K8s 清单中的错误配置
trivy config --severity CRITICAL,HIGH ./kubernetes/

# 文件系统扫描（本地项目）
trivy fs --scanners vuln,secret ./

# 生成 CycloneDX SBOM
trivy image --format cyclonedx --output sbom.json myapp:latest

# 生成 SPDX SBOM
trivy image --format spdx-json --output sbom-spdx.json myapp:latest

# 扫描已有 SBOM 中的漏洞
trivy sbom ./sbom.json

# 忽略未修复漏洞
trivy image --ignore-unfixed --severity CRITICAL alpine:3.18

# 输出 SARIF 格式用于 GitHub Advanced Security
trivy image --format sarif --output trivy.sarif myapp:latest
```

## 严重程度级别

| 级别 | CVSS 评分 | CI 门控默认行为 |
|-------|------------|-----------------|
| 严重（CRITICAL） | 9.0 - 10.0 | 阻断 |
| 高危（HIGH） | 7.0 - 8.9 | 阻断 |
| 中危（MEDIUM） | 4.0 - 6.9 | 警告 |
| 低危（LOW） | 0.1 - 3.9 | 通过 |

## 扫描器类型

| 扫描器 | 参数 | 扫描目标 |
|---------|------|---------|
| vuln | `--scanners vuln` | 操作系统软件包、语言依赖项 |
| misconfig | `--scanners misconfig` | Dockerfile、K8s、Terraform |
| secret | `--scanners secret` | API 密钥、密码、令牌 |
| license | `--scanners license` | 软件包许可证合规 |

## GitHub Actions 集成

```yaml
- name: Trivy 漏洞扫描
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: 'myapp:${{ github.sha }}'
    format: 'sarif'
    output: 'trivy-results.sarif'
    severity: 'CRITICAL,HIGH'
    exit-code: '1'
```

## 退出码

| 退出码 | 含义 |
|------|---------|
| 0 | 未发现漏洞（或低于阈值） |
| 1 | 发现符合严重性过滤条件的漏洞 |

## JSON 输出结构

```json
{
  "Results": [{
    "Target": "alpine:3.18 (alpine 3.18.0)",
    "Type": "alpine",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2023-xxxx",
      "PkgName": "openssl",
      "InstalledVersion": "3.1.0-r0",
      "FixedVersion": "3.1.1-r0",
      "Severity": "HIGH"
    }]
  }]
}
```

### 参考资料

- Trivy 文档：https://trivy.dev/docs/latest/
- Trivy GitHub：https://github.com/aquasecurity/trivy
- trivy-action：https://github.com/aquasecurity/trivy-action

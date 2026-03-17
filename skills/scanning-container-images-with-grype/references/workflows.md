# 工作流程 - 使用 Grype 扫描容器镜像（Container Image Scanning）

## 阶段 1：环境配置

### 安装 Grype 和 Syft
```bash
# 安装 Grype
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# 安装 Syft 用于 SBOM 生成
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# 验证安装
grype version
syft version
```

### 配置 Grype
```bash
# 创建配置目录
mkdir -p ~/.grype

# 创建配置文件
cat > ~/.grype/.grype.yaml <<EOF
check-for-app-update: false
fail-on-severity: "high"
db:
  auto-update: true
  cache-dir: "/tmp/grype-db"
  max-allowed-built-age: 120h
ignore:
  # 在此添加已知的误报
  []
EOF
```

## 阶段 2：镜像扫描工作流程

### 步骤 1 - 生成 SBOM
```bash
syft ${IMAGE_REF} -o spdx-json > sbom.spdx.json
syft ${IMAGE_REF} -o cyclonedx-json > sbom.cdx.json
```

### 步骤 2 - 运行漏洞扫描
```bash
# 直接扫描
grype ${IMAGE_REF} -o json > vulnerability-report.json

# 或从 SBOM 扫描（重复扫描时更快）
grype sbom:sbom.spdx.json -o json > vulnerability-report.json
```

### 步骤 3 - 评估结果
```bash
# 按严重级别统计
cat vulnerability-report.json | jq '.matches | group_by(.vulnerability.severity) | map({severity: .[0].vulnerability.severity, count: length})'

# 列出严重（Critical）和高危（High）发现
cat vulnerability-report.json | jq '[.matches[] | select(.vulnerability.severity == "Critical" or .vulnerability.severity == "High") | {id: .vulnerability.id, severity: .vulnerability.severity, package: .artifact.name, version: .artifact.version, fix: .vulnerability.fix.versions}]'
```

### 步骤 4 - 门禁决策
```bash
# 自动化门禁检查
grype ${IMAGE_REF} --fail-on high
EXIT_CODE=$?

if [ $EXIT_CODE -ne 0 ]; then
    echo "GATE FAILED: High or Critical vulnerabilities found"
    exit 1
fi
```

## 阶段 3：CI/CD 集成

### GitHub Actions 完整工作流程
```yaml
name: Container Security Scan
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Generate SBOM
        uses: anchore/sbom-action@v0
        with:
          image: myapp:${{ github.sha }}
          format: spdx-json
          output-file: sbom.spdx.json

      - name: Scan for vulnerabilities
        uses: anchore/scan-action@v4
        id: scan
        with:
          image: myapp:${{ github.sha }}
          fail-build: true
          severity-cutoff: high
          output-format: sarif

      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.scan.outputs.sarif }}

      - name: Upload SBOM artifact
        uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom.spdx.json
```

## 阶段 4：报告与整改

### 生成人类可读报告
```bash
# 表格输出（含完整详情）
grype ${IMAGE_REF} -o table > scan-report.txt

# 使用模板生成自定义 HTML 报告
grype ${IMAGE_REF} -o template -t report.tmpl > report.html
```

### 整改工作流程
1. 从扫描输出中审查严重/高危发现
2. 检查是否有可用的修复版本（JSON 输出中的 `fix.versions`）
3. 将基础镜像更新至最新已修补版本
4. 更新应用程序依赖项
5. 重新构建并重新扫描以验证整改效果
6. 将已接受的风险添加到 `.grype.yaml` 的 ignore 列表并附上书面理由

## 阶段 5：持续监控

### 定期重新扫描
```yaml
# GitHub Actions 定期扫描
name: Scheduled Vulnerability Scan
on:
  schedule:
    - cron: '0 6 * * 1'  # 每周一上午 6 点

jobs:
  rescan:
    runs-on: ubuntu-latest
    steps:
      - name: Scan production images
        run: |
          for image in $(cat image-inventory.txt); do
            grype ${image} --fail-on critical -o json > "report-$(echo $image | tr '/:' '-').json"
          done
```

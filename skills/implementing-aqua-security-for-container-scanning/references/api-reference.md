# API 参考：容器镜像漏洞扫描器（Trivy）

## 依赖

| 库 | 版本 | 用途 |
|---------|---------|---------|
| trivy CLI | >=0.50 | 容器镜像扫描（通过 subprocess 调用） |

## CLI 用法

```bash
python scripts/agent.py \
  --images nginx:latest alpine:3.19 myapp:v1.2 \
  --severity CRITICAL,HIGH \
  --sbom \
  --output-dir /reports/ \
  --output trivy_report.json
```

## 函数

### `check_trivy_installed() -> bool`
通过运行 `trivy --version` 验证 Trivy CLI 是否在 PATH 中可用。

### `scan_image(image, severity, ignore_unfixed) -> dict`
运行 `trivy image --format json --severity CRITICAL,HIGH <image>`。返回解析后的 JSON 输出。

### `scan_image_misconfig(image) -> dict`
运行 `trivy image --scanners misconfig` 检测 Dockerfile 和配置问题。

### `scan_image_secrets(image) -> dict`
运行 `trivy image --scanners secret` 查找镜像层中嵌入的敏感信息。

### `generate_sbom(image, output_path) -> bool`
运行 `trivy image --format cyclonedx` 生成 CycloneDX SBOM。

### `parse_vuln_results(scan_data) -> list`
从 Trivy JSON 中提取漏洞详情：VulnerabilityID、PkgName、InstalledVersion、FixedVersion、Severity。

### `compute_summary(vulns) -> dict`
按严重性级别（CRITICAL/HIGH/MEDIUM/LOW）统计漏洞数量及可修复数量。

### `scan_multiple_images(images, severity) -> dict`
编排多个镜像的扫描并聚合结果。

## 使用的 Trivy CLI 命令

| 命令 | 用途 |
|---------|---------|
| `trivy image --format json` | 以 JSON 输出进行漏洞扫描 |
| `trivy image --scanners misconfig` | 配置错误检测 |
| `trivy image --scanners secret` | 检测层中的敏感信息 |
| `trivy image --format cyclonedx` | SBOM 生成 |

## 输出格式

```json
{
  "images": [{"image": "nginx:latest", "summary": {"CRITICAL": 2, "HIGH": 5, "fixable": 4}}],
  "overall_summary": {"CRITICAL": 2, "HIGH": 5, "total": 7}
}
```

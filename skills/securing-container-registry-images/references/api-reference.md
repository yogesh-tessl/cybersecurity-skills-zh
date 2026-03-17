# API 参考：保护容器仓库镜像

## Trivy CLI
```bash
trivy image [OPTIONS] IMAGE
```
| 参数 | 描述 |
|------|------|
| `--severity` | 按严重级别过滤：CRITICAL,HIGH,MEDIUM,LOW |
| `--format` | 输出格式：table、json、sarif、spdx-json |
| `--exit-code 1` | 发现漏洞时以退出码 1 退出 |
| `--scanners` | 扫描器类型：vuln、misconfig、secret |
| `--output FILE` | 将结果写入文件 |

## Cosign CLI
| 命令 | 描述 |
|------|------|
| `cosign sign --key KEY IMAGE` | 使用私钥对镜像签名 |
| `cosign verify --key KEY IMAGE` | 验证镜像签名 |
| `cosign generate-key-pair` | 生成签名密钥对 |
| `cosign attest --predicate FILE IMAGE` | 附加已签名的证明（Attestation） |
| `cosign attach sbom --sbom FILE IMAGE` | 将 SBOM 附加到镜像 |

## Syft CLI（SBOM 生成）
```bash
syft IMAGE -o FORMAT > output.json
```
支持格式：`spdx-json`、`cyclonedx-json`、`table`、`json`

## boto3 ECR 客户端

| 方法 | 描述 |
|------|------|
| `describe_repositories()` | 获取仓库配置（扫描设置、不可变性） |
| `put_image_scanning_configuration()` | 启用/禁用推送时扫描 |
| `put_image_tag_mutability()` | 设置标签不可变性（MUTABLE/IMMUTABLE） |
| `put_lifecycle_policy()` | 设置镜像清理规则 |
| `describe_image_scan_findings()` | 获取某镜像的扫描结果 |
| `list_images()` | 列出镜像（按已标记/未标记过滤） |
| `get_lifecycle_policy()` | 获取当前生命周期策略 |

### ECR 扫描结果结构
```python
{
    "findingSeverityCounts": {"CRITICAL": 2, "HIGH": 5},
    "findings": [
        {"name": "CVE-2024-xxxx", "severity": "CRITICAL", "uri": "..."}
    ]
}
```

## 参考资料
- Trivy 文档: https://aquasecurity.github.io/trivy/
- Cosign 文档: https://docs.sigstore.dev/cosign/overview/
- Syft 文档: https://github.com/anchore/syft
- ECR API: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ecr.html

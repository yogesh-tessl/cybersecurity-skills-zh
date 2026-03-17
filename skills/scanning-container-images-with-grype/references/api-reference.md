# API 参考：使用 Grype 扫描容器镜像

## Grype CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `grype <image>` | 扫描容器镜像 |
| `grype <image> -o json` | JSON 格式输出 |
| `grype <image> -o sarif` | SARIF 格式输出（用于 GitHub Security） |
| `grype <image> --fail-on critical` | 达到指定严重性时非零退出 |
| `grype <image> --only-fixed` | 仅显示可修复漏洞 |
| `grype sbom:<file>` | 扫描预生成的 SBOM |
| `grype dir:<path>` | 扫描本地目录 |
| `grype db status` | 检查漏洞数据库状态 |
| `grype db update` | 更新漏洞数据库 |

## 输入源

| 来源 | 语法 | 描述 |
|--------|--------|-------------|
| 镜像仓库 | `grype nginx:latest` | 从仓库拉取 |
| Docker daemon | `grype docker:myapp:1.0` | 本地 Docker 镜像 |
| 存档 | `grype docker-archive:image.tar` | 已保存的 tar 存档 |
| OCI 目录 | `grype oci-dir:path/` | OCI 布局目录 |
| SBOM | `grype sbom:bom.json` | CycloneDX/SPDX SBOM |
| 目录 | `grype dir:/path/` | 文件系统扫描 |

## 严重程度级别

| 级别 | CVSS 范围 | 处理措施 |
|-------|-----------|--------|
| 严重（Critical） | 9.0 - 10.0 | 立即修复 |
| 高危（High） | 7.0 - 8.9 | 部署前修复 |
| 中危（Medium） | 4.0 - 6.9 | 计划修复 |
| 低危（Low） | 0.1 - 3.9 | 接受或后续修复 |
| 可忽略（Negligible） | 0.0 | 仅供参考 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `subprocess` | 标准库 | 执行 grype CLI |
| `json` | 标准库 | 解析 JSON 输出 |
| `pathlib` | 标准库 | 文件路径处理 |

## 参考资料

- Grype GitHub：https://github.com/anchore/grype
- Anchore Scan Action：https://github.com/anchore/scan-action
- Syft SBOM 生成器：https://github.com/anchore/syft

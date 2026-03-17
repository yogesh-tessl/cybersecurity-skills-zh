# 标准参考 — 使用 Trivy 扫描 Docker 镜像（Docker Image Scanning with Trivy）

## NIST SP 800-190 — 应用容器安全指南

### 相关控制
- **镜像漏洞管理**：组织应维护一套扫描和修复容器镜像漏洞的流水线
- **镜像来源（Image Provenance）**：使用内容信任和签名来验证镜像来源和完整性
- **SBOM 生成**：为所有容器镜像生成软件物料清单（Software Bill of Materials）

## CIS Docker Benchmark v1.8.0

### 第 4 节：容器镜像和构建文件
- 4.4：确保对镜像进行扫描并重新构建以包含安全补丁
- 4.5：确保已启用 Docker 的内容信任（Content Trust）
- 4.8：确保已删除 setuid 和 setgid 权限

## NIST SSDF（安全软件开发框架，Secure Software Development Framework）

### PW.4 — 复用现有的安全软件
- PW.4.1：验证第三方软件组件没有已知漏洞
- PW.4.4：验证软件组件来自可信来源

### RV.1 — 识别并确认漏洞
- RV.1.1：从漏洞通知中收集信息
- RV.1.2：审查、分析和/或测试代码以识别漏洞

## OWASP 容器安全验证标准

### V2：镜像安全
- 2.1：验证镜像在部署前已扫描已知漏洞
- 2.2：验证基础镜像来自可信来源
- 2.3：验证镜像不包含嵌入的密钥
- 2.4：验证镜像中已删除不必要的软件包
- 2.5：验证镜像使用最小化基础镜像（distroless/Alpine）

## 美国总统行政令 14028 — 改善国家网络安全

### SBOM 要求
- 软件生产者必须为联邦软件提供 SBOM
- SBOM 必须遵循 NTIA 最低要素
- 支持的格式：SPDX、CycloneDX
- Trivy 支持 SPDX 和 CycloneDX SBOM 生成

## Trivy 漏洞评分

### CVSS v3.1 严重性映射
| 分值范围 | 严重性 | Trivy 标志 |
|-------------|----------|-----------|
| 9.0 - 10.0 | CRITICAL | --severity CRITICAL |
| 7.0 - 8.9 | HIGH | --severity HIGH |
| 4.0 - 6.9 | MEDIUM | --severity MEDIUM |
| 0.1 - 3.9 | LOW | --severity LOW |
| N/A | UNKNOWN | --severity UNKNOWN |

### 漏洞数据来源
| 来源 | 覆盖范围 |
|--------|----------|
| NVD | 所有 CVE |
| GHSA | GitHub 生态软件包 |
| Red Hat OVAL | RHEL, CentOS |
| Debian Security Tracker | Debian |
| Ubuntu CVE Tracker | Ubuntu |
| Alpine SecDB | Alpine Linux |
| Amazon ALAS | Amazon Linux |
| SUSE OVAL | SUSE/openSUSE |
| Wolfi SecDB | Wolfi/Chainguard |

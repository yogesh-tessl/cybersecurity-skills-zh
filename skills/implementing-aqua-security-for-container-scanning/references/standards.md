# 容器扫描标准参考

## NIST SP 800-190：应用程序容器安全指南

| 建议 | Trivy 覆盖范围 |
|---------------|---------------|
| 4.1 镜像漏洞 | 操作系统包和应用依赖的 CVE 扫描 |
| 4.2 镜像配置缺陷 | Dockerfile 的基础设施即代码（IaC）错误配置扫描 |
| 4.3 嵌入式恶意软件 | 密钥扫描检测嵌入的凭据 |
| 4.4 嵌入式明文密钥 | 基于正则和熵值的密钥扫描器 |
| 4.5 使用不可信镜像 | 注册表扫描和镜像来源验证 |

## CIS Docker Benchmark v1.6 对齐

| CIS 控制 | Trivy 检查 |
|-------------|-------------|
| 4.1 确保镜像由可信基础创建 | 基础镜像漏洞扫描 |
| 4.3 确保未安装不必要的包 | SBOM 生成揭示完整包清单 |
| 4.6 添加 HEALTHCHECK 指令 | Dockerfile 错误配置检查 |
| 4.9 确保使用 COPY 而非 ADD | Dockerfile 错误配置检查 |
| 4.10 确保密钥未存储在 Dockerfile 中 | 文件系统扫描中的密钥检测 |

## 漏洞数据库来源

| 来源 | 覆盖范围 | 更新频率 |
|--------|----------|------------------|
| NVD（NIST） | 所有 CVE | 持续更新 |
| Alpine SecDB | Alpine Linux 包 | 每日 |
| Debian Security Tracker | Debian 包 | 每日 |
| Ubuntu CVE Tracker | Ubuntu 包 | 每日 |
| Red Hat OVAL | RHEL/CentOS 包 | 每日 |
| GitHub Advisory Database | 语言包 | 持续更新 |
| Go Vulnerability Database | Go 模块 | 持续更新 |
| RustSec Advisory Database | Rust crates | 持续更新 |

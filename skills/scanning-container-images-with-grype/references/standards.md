# 标准与参考 — 使用 Grype 扫描容器镜像（Container Image Scanning with Grype）

## 行业标准

### NIST SP 800-190：应用容器安全指南
- 第 4.1 节：镜像漏洞 — 建议在部署前扫描镜像中的已知漏洞
- 第 4.2 节：镜像配置缺陷 — 涵盖容器镜像中的配置错误
- 建议将漏洞扫描集成到 CI/CD 流水线中

### CIS Docker Benchmark v1.6
- 规则 4.1：确保已为容器创建用户
- 规则 4.6：向容器镜像添加 HEALTHCHECK 指令
- 规则 4.9：确保使用 COPY 而非 ADD
- 规则 4.10：确保 Dockerfile 中未存储密钥

### NIST SP 800-53 Rev 5
- RA-5：漏洞监控与扫描
- SI-2：缺陷修复
- CM-6：配置设置
- SA-11：开发者安全测试和评估

### OWASP 容器安全
- VS-001：漏洞扫描 — 对容器镜像扫描已知漏洞
- VS-002：SBOM 生成 — 生成并维护软件物料清单（Software Bill of Materials）
- VS-003：基础镜像选择 — 使用最小化、可信的基础镜像

## 漏洞数据库

| 数据库 | URL | 更新频率 |
|----------|-----|-----------------|
| NVD（美国国家漏洞数据库，National Vulnerability Database） | https://nvd.nist.gov/ | 持续更新 |
| GitHub Advisory Database | https://github.com/advisories | 持续更新 |
| OSV（开源漏洞，Open Source Vulnerabilities） | https://osv.dev/ | 持续更新 |
| Alpine SecDB | https://secdb.alpinelinux.org/ | 每日 |
| Debian Security Tracker | https://security-tracker.debian.org/ | 每日 |

## CVSS 评分参考

| 严重性 | CVSS v3.1 分值 | 建议操作 |
|----------|-----------------|-------------------|
| 严重（Critical） | 9.0 - 10.0 | 阻止部署，立即修复 |
| 高（High） | 7.0 - 8.9 | 阻止生产环境部署 |
| 中（Medium） | 4.0 - 6.9 | 跟踪并在 SLA 内修复 |
| 低（Low） | 0.1 - 3.9 | 接受风险或在下一周期修复 |
| 无（None） | 0.0 | 仅供参考 |

## 合规映射

### PCI DSS v4.0
- 要求 6.3.1：识别和管理安全漏洞
- 要求 6.3.3：更新系统组件以修复已知漏洞

### SOC 2
- CC7.1：为实现目标，实体使用检测和监控程序来识别可能导致引入新漏洞的配置变化

### FedRAMP
- RA-5(2)：在新扫描前 30 天内更新扫描的漏洞信息
- RA-5(5)：为漏洞扫描活动实施特权访问授权

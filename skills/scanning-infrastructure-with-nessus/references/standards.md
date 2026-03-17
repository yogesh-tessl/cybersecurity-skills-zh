# 标准与参考 — 使用 Nessus 扫描基础设施（Scanning Infrastructure with Nessus）

## 行业标准
- **NIST SP 800-115**：信息安全测试与评估技术指南
- **NIST SP 800-53 RA-5**：漏洞监控与扫描控制族
- **PCI DSS v4.0 要求 11.3**：内部和外部漏洞扫描
- **CIS Controls v8 控制 7**：持续漏洞管理（Continuous Vulnerability Management）
- **ISO 27001:2022 A.8.8**：技术漏洞管理

## Tenable 文档
- Tenable Nessus 用户指南：https://docs.tenable.com/nessus/
- Nessus REST API 参考：https://docs.tenable.com/nessus/api/
- Nessus 命令行参考（2026 年 1 月）：https://docs.tenable.com/nessus/command-line-reference/
- Nessus 插件族：https://www.tenable.com/plugins/nessus/families
- Tenable Agent CLI 命令：https://docs.tenable.com/agent/Content/NessusCLIAgent.htm

## CVE 与漏洞数据库
- 美国国家漏洞数据库（NVD）：https://nvd.nist.gov/
- MITRE CVE 项目：https://cve.mitre.org/
- Tenable 插件数据库：https://www.tenable.com/plugins
- CISA 已知被利用漏洞目录：https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## 合规审计文件
- CIS Benchmarks：https://www.cisecurity.org/benchmark
- DISA STIGs：https://public.cyber.mil/stigs/
- PCI DSS ASV 扫描：https://www.pcisecuritystandards.org/assessors_and_solutions/approved_scanning_vendors

## 扫描配置标准
| 参数 | 建议值 | 备注 |
|-----------|------------------|-------|
| 端口范围 | 1-65535（全端口） | 用于全面扫描 |
| 扫描速度 | 正常（Normal） | 在速度与准确性之间取得平衡 |
| 最大并发主机数 | 30 | 根据网络容量调整 |
| 每主机最大并发检查数 | 5 | 防止主机过载 |
| 网络超时 | 5 秒 | 对于高延迟网络可适当增加 |
| 插件超时 | 320 秒 | 默认值；对于响应慢的目标可适当增加 |

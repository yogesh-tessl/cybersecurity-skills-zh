# API参考：为OT系统实施补丁管理

## ICS-CERT公告API

```bash
# 查询CISA ICS公告（RSS/JSON）
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | jq '.vulnerabilities[] | select(.vendorProject | test("Siemens|Rockwell|Schneider"))'

# NVD API查询ICS相关CVE
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=SCADA&resultsPerPage=20"
```

## 供应商补丁来源

| 供应商 | 公告来源 | 通知方式 |
|--------|---------|---------|
| Siemens | ProductCERT (cert.siemens.com) | RSS + 邮件 |
| Rockwell | 知识库 (rockwellautomation.custhelp.com) | 邮件 |
| Schneider | PSIRT (se.com/ww/en/work/support/cybersecurity) | RSS + 邮件 |
| ABB | 网络安全公告 (abb.com) | 邮件 |
| Honeywell | PSIRT公告 | 邮件 |

## 补丁优先级矩阵

| CVSS分数 | 已被利用 | OT影响 | 优先级 | SLA |
|----------|---------|--------|--------|-----|
| 9.0 - 10.0 | 是 | 安全系统 | P1 紧急 | 下一个维护窗口 |
| 7.0 - 8.9 | 是 | 控制系统 | P2 严重 | 30天 |
| 7.0 - 8.9 | 否 | 非安全系统 | P3 高 | 90天 |
| 4.0 - 6.9 | 否 | 任意 | P4 中 | 180天 |
| 0.1 - 3.9 | 否 | 任意 | P5 低 | 下一次计划停机 |

## NERC CIP-007-6 R2要求

| 子要求 | 描述 |
|--------|------|
| R2.1 | 用于跟踪的补丁管理流程 |
| R2.2 | 在补丁发布后35天内完成评估 |
| R2.3 | 在规定时间内部署适用的补丁 |
| R2.4 | 记录未应用补丁的缓解计划 |

## IEC 62443-2-3补丁管理生命周期

| 阶段 | 操作 |
|------|------|
| 监控 | 订阅供应商公告和ICS-CERT |
| 评估 | 评估补丁与OT环境的兼容性 |
| 测试 | 在镜像生产环境的预演环境中验证 |
| 计划 | 在维护窗口期间制定回滚计划 |
| 部署 | 带过程验证的分阶段部署 |
| 验证 | 补丁后确认功能和安全性 |

## 补偿控制措施（无法打补丁时）

| 控制措施 | 适用场景 |
|---------|---------|
| 网络隔离 | 隔离未打补丁的系统 |
| 应用程序白名单 | 防止漏洞利用执行 |
| 虚拟打补丁（IPS规则） | 阻止已知漏洞利用向量 |
| 增强监控 | 检测漏洞利用尝试 |
| 物理访问限制 | 限制控制台访问 |

## WSUS/SCCM OT配置

```powershell
# WSUS: 仅对OT测试组审批补丁
Approve-WsusUpdate -Update $update -Action Install -TargetGroupName "OT-Test-Ring"
```

### 参考资料

- IEC 62443-2-3: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- NERC CIP-007-6: https://www.nerc.com/pa/Stand/Reliability%20Standards/CIP-007-6.pdf
- CISA ICS公告: https://www.cisa.gov/news-events/ics-advisories
- NVD API: https://nvd.nist.gov/developers/vulnerabilities

# API 参考：补丁星期二响应流程

## MSRC 安全更新 API
```
GET https://api.msrc.microsoft.com/cvrf/v3.0/Updates('{yyyy-Mon}')
api-key: YOUR_MSRC_KEY
Accept: application/json
```

## CVRF 漏洞字段
| 字段 | 描述 |
|-------|-------------|
| `CVE` | CVE 标识符 |
| `Title.Value` | 漏洞标题 |
| `Threats[].Description.Value` | 严重性、利用状态 |
| `CVSSScoreSets[].BaseScore` | CVSS v3 基础分数 |
| `ProductStatuses[].ProductID` | 受影响产品 ID |
| `Remediations[].URL` | KB 文章 / 补丁 URL |

## CISA 已知已利用漏洞（KEV）
```
GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
```

### KEV 条目字段
| 字段 | 描述 |
|-------|-------------|
| `cveID` | CVE 标识符 |
| `vendorProject` | 厂商名称 |
| `product` | 产品名称 |
| `dateAdded` | 加入 KEV 的日期 |
| `dueDate` | 修复截止日期 |

## 补丁优先级矩阵（Patch Priority Matrix）
| 优先级 | 标准 | SLA |
|----------|----------|-----|
| 紧急（Emergency） | 已利用 + KEV + CVSS >= 9.0 | 24 小时 |
| 严重（Critical） | 已利用或 KEV + CVSS >= 7.0 | 72 小时 |
| 标准（Standard） | CVSS >= 7.0，无利用 | 7 天 |
| 常规（Routine） | CVSS < 7.0，无利用 | 30 天 |

## NVD API v2
```
GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE-ID}
apiKey: YOUR_NVD_KEY
```

## WSUS 部署 API（PowerShell）
```powershell
$wsus = Get-WsusServer
$update = $wsus.SearchUpdates("KB5034441")
$group = $wsus.GetComputerTargetGroup("Production")
$update.Approve("Install", $group)
```

## 部署阶段时间线
| 阶段 | 时间窗口 | 目标 |
|-------|--------|---------|
| 紧急（Emergency） | 0-24 小时 | 关键服务器、已利用 CVE |
| 试点（Pilot） | 24-72 小时 | 测试组（5% 的设备） |
| 广泛（Broad） | 3-7 天 | 所有生产系统 |
| 清理（Cleanup） | 7-30 天 | 例外情况、回滚监控 |

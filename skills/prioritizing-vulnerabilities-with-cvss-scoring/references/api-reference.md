# API 参考：使用 CVSS 评分确定漏洞优先级

## CVSS v3.1 基础指标

| 指标 | 取值 | 描述 |
|------|------|------|
| AV（攻击向量） | N、A、L、P | 网络、相邻、本地、物理 |
| AC（攻击复杂性） | L、H | 低、高 |
| PR（所需权限） | N、L、H | 无、低、高 |
| UI（用户交互） | N、R | 无、需要 |
| S（范围） | U、C | 不变、变化 |
| C（机密性） | N、L、H | 无、低、高 |
| I（完整性） | N、L、H | 无、低、高 |
| A（可用性） | N、L、H | 无、低、高 |

## 严重性评级

| 分数范围 | 评级 |
|----------|------|
| 0.0 | 无 |
| 0.1-3.9 | 低 |
| 4.0-6.9 | 中 |
| 7.0-8.9 | 高 |
| 9.0-10.0 | 严重 |

## EPSS API（FIRST.org）

| 端点 | 描述 |
|------|------|
| `GET https://api.first.org/data/v1/epss?cve=CVE-XXXX` | 获取 EPSS 评分 |
| 响应：`data[].epss` | 利用概率（0-1） |
| 响应：`data[].percentile` | 百分位排名 |

## CISA KEV 目录

| 字段 | 描述 |
|------|------|
| URL | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| `vulnerabilities[].cveID` | CVE 标识符 |
| `vulnerabilities[].dateAdded` | 添加到 KEV 的日期 |
| `vulnerabilities[].dueDate` | 修复截止日期 |

## 优先级评分公式

```
priority = cvss_score * 10
  + 30 如果在 CISA KEV 中
  + 20 如果 EPSS > 0.5
  + 10 如果 EPSS > 0.1
```

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | 获取 EPSS 和 KEV 数据 |
| `math` | 标准库 | CVSS 评分四舍五入 |
| `json` | 标准库 | 报告生成 |

## 参考资料

- CVSS v3.1 规范：https://www.first.org/cvss/specification-document
- EPSS 模型：https://www.first.org/epss/
- CISA KEV：https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD：https://nvd.nist.gov/

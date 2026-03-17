# API 参考：使用 Nessus 扫描基础设施

## Nessus REST API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| POST | `/session` | 认证并获取令牌 |
| GET | `/scans` | 列出所有扫描 |
| POST | `/scans` | 创建新扫描 |
| POST | `/scans/{id}/launch` | 启动扫描 |
| GET | `/scans/{id}` | 获取扫描结果 |
| POST | `/scans/{id}/export` | 导出扫描结果 |
| GET | `/scans/{id}/export/{fid}/status` | 检查导出状态 |
| GET | `/scans/{id}/hosts/{hid}` | 获取主机详情 |

## 扫描类型

| 类型 | 模板 UUID | 使用场景 |
|------|-----------|----------|
| 基础网络扫描 | `ab4bacd2-...` | 标准漏洞扫描 |
| 高级扫描 | `ad629e16-...` | 自定义插件选择 |
| 认证补丁审计 | `0c3a6b1f-...` | 认证补丁检查 |
| Web 应用测试 | `1c35d5a5-...` | Web 漏洞扫描 |
| 合规审计 | `bbd4f805-...` | CIS/STIG/PCI 检查 |

## 严重性级别

| 级别 | 值 | CVSS 范围 | SLA |
|------|-----|-----------|-----|
| 严重 | 4 | 9.0 - 10.0 | 立即 |
| 高 | 3 | 7.0 - 8.9 | 7-14 天 |
| 中 | 2 | 4.0 - 6.9 | 30 天 |
| 低 | 1 | 0.1 - 3.9 | 下次维护窗口 |
| 信息 | 0 | 不适用 | 无需操作 |

## 导出格式

| 格式 | 描述 |
|------|------|
| `nessus` | XML 格式，可导入其他工具 |
| `csv` | 逗号分隔格式，用于电子表格分析 |
| `html` | 人类可读的 HTML 报告 |
| `pdf` | 格式化 PDF 报告 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | Nessus REST API 调用 |
| `json` | 标准库 | 解析 API 响应 |
| `urllib3` | >=1.26 | SSL 警告抑制 |

## 参考资料

- Nessus REST API：https://developer.tenable.com/reference/navigate
- Tenable 文档：https://docs.tenable.com/nessus/
- Nessus CLI：https://docs.tenable.com/nessus/Content/NessusCLI.htm

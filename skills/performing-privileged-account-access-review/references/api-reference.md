# 特权账户访问审查 — API 参考

## CSV 输入格式

代理读取包含以下列的 CSV 文件：

| 列名 | 类型 | 描述 |
|------|------|------|
| `username` | string | 账户标识符（SAMAccountName 或 UPN） |
| `owner` | string | 分配的账户所有者/经理 |
| `roles` | string | 分号分隔的特权角色 |
| `last_used` | string | 最后交互登录的 ISO 日期 `YYYY-MM-DD` |
| `last_certified` | string | 最近一次访问审查的 ISO 日期 `YYYY-MM-DD` |
| `account_type` | string | `human`、`service` 或 `shared` |

## 执行的检查项

### 过期账户检测
标记 `last_used` 日期超过可配置阈值（默认 90 天）的账户。没有 `last_used` 值的账户自动标记为高严重性。

### 共享账户检测
将 `username` 与常见共享账户模式进行匹配：`admin`、`root`、`service`、`svc_`、`shared`、`generic`、`temp`。对与这些模式匹配且没有分配 `owner` 的账户进行标记。

### 过度权限检测
将 `roles` 字段与高风险角色名称进行比对：Domain Admin、Enterprise Admin、Schema Admin、Global Admin、Super Admin、Root。任何匹配都会触发严重发现。

### 重新认证合规性
将 `last_certified` 与可配置的间隔（默认 180 天）进行比较。从未认证的账户标记为严重。

## 输出结构

```json
{
  "report": "privileged_account_access_review",
  "generated_at": "ISO-8601 时间戳",
  "total_accounts": 150,
  "total_findings": 12,
  "severity_summary": {"critical": 3, "high": 7, "medium": 2},
  "findings": [
    {
      "account": "svc_backup",
      "issue": "shared_account_no_owner",
      "severity": "critical",
      "detail": "疑似共享账户（匹配 'svc_'），无分配所有者"
    }
  ]
}
```

## 合规框架

- **NIST SP 800-53 AC-2**：账户管理 — 特权账户定期审查
- **CIS Controls v8 5.3**：45 天无活动后禁用休眠账户
- **PCI DSS 8.1.4**：90 天内移除/禁用非活跃用户账户
- **SOX Section 404**：财务报告内部控制要求访问审查
- **ISO 27001 A.9.2.5**：按计划间隔审查用户访问权限

## CLI 用法

```bash
python agent.py --input accounts.csv --stale-days 90 --cert-days 180 --output report.json
```

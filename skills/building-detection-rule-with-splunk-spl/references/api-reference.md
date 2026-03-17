# API 参考：Splunk SPL 检测规则

## Splunk REST API - 已保存搜索
```
POST /servicesNS/{owner}/{app}/saved/searches
Authorization: Bearer TOKEN
```
| 字段 | 描述 |
|-------|-------------|
| `name` | 已保存搜索名称 |
| `search` | SPL 查询字符串 |
| `is_scheduled` | 1 表示已调度 |
| `cron_schedule` | Cron 表达式（如 `*/5 * * * *`） |
| `dispatch.earliest_time` | 搜索窗口起始时间 |
| `alert.severity` | 1-5（信息到严重） |
| `alert_type` | `number of events` |
| `alert_threshold` | 触发阈值 |

## 关键 SPL 命令
| 命令 | 描述 |
|---------|-------------|
| `stats count by field` | 按字段聚合事件 |
| `where count > N` | 筛选结果 |
| `table field1, field2` | 选择字段 |
| `eval` | 计算新字段 |
| `lookup` | 从查找表富化 |
| `tstats` | 加速数据模型搜索 |
| `join` | 连接两个数据集 |

## 用于检测的 Windows Event ID
| EventCode | 来源 | 描述 |
|-----------|--------|-------------|
| 4624 | Security | 登录成功 |
| 4625 | Security | 登录失败 |
| 4648 | Security | 显式凭据登录 |
| 4698 | Security | 计划任务已创建 |
| 4104 | PowerShell | 脚本块日志 |
| 1 | Sysmon | 进程创建 |
| 3 | Sysmon | 网络连接 |
| 10 | Sysmon | 进程访问 |

## 告警严重性级别
| 级别 | 值 | 描述 |
|-------|-------|-------------|
| Info（信息） | 1 | 信息性 |
| Low（低） | 2 | 低风险 |
| Medium（中） | 3 | 中风险 |
| High（高） | 4 | 高风险 |
| Critical（严重） | 5 | 严重风险 |

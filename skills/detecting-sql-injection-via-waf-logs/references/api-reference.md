# API 参考：通过 WAF 日志检测 SQL 注入

## ModSecurity 审计日志章节
| 章节 | 内容 |
|---------|---------|
| A | 审计日志头（时间戳、事务 ID） |
| B | 请求头（方法、URI、HTTP 版本） |
| C | 请求体 |
| E | 响应体 |
| F | 响应头 |
| H | 审计日志尾（规则匹配、动作） |

## OWASP CRS SQLi 规则（942xxx）
| 规则 ID | 描述 |
|---------|-------------|
| 942100 | 通过 libinjection 检测 SQL 注入 |
| 942110 | SQL 注入（常见关键字） |
| 942120 | 检测到 SQL 注入运算符 |
| 942130 | SQL 注入恒真式（Tautology） |
| 942150 | 检测到 SQL 注入函数 |
| 942160 | 盲注（sleep/benchmark） |
| 942170 | UNION 联合查询注入 |
| 942190 | MSSQL 代码执行 |
| 942200 | MySQL 注释混淆 |
| 942210 | 链式 SQL 注入 |
| 942280 | PostgreSQL/MSSQL sleep |
| 942290 | MongoDB 注入 |

## SQL 注入类型
| 类型 | 模式 | 严重级别 |
|------|---------|----------|
| UNION 联合查询型 | `UNION SELECT` | Critical |
| 时间盲注型 | `SLEEP()`, `BENCHMARK()`, `WAITFOR DELAY` | Critical |
| 报错注入型 | `EXTRACTVALUE()`, `UPDATEXML()` | High |
| 恒真式型 | `OR 1=1`, `AND 1=1` | High |
| 堆叠查询型 | `'; DROP TABLE` | Critical |
| 信息架构枚举型 | `INFORMATION_SCHEMA` | High |
| 文件访问型 | `LOAD_FILE()`, `INTO OUTFILE` | Critical |

## AWS WAF 日志格式（JSON）
```json
{
  "httpRequest": {
    "clientIp": "203.0.113.42",
    "uri": "/api/users",
    "args": "id=1' OR 1=1--",
    "httpMethod": "GET"
  },
  "action": "BLOCK",
  "ruleGroupList": [{"ruleId": "SQLi_BODY"}]
}
```

## 活动检测逻辑
- 按来源 IP 对请求分组
- 将 SQLi 尝试 >= 5 次的 IP 标记为活动
- 请求数 > 20 的 IP 归类为自动化工具
- 同一 IP 发起多种攻击类型 = 多阶段攻击活动

## MITRE ATT&CK
- T1190 - 利用面向公众的应用程序（Exploit Public-Facing Application）

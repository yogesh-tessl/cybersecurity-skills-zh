# ModSecurity WAF 日志记录 — API 参考

## 主要 ModSecurity 指令

| 指令 | 描述 |
|-----------|-------------|
| `SecRuleEngine On/Off/DetectionOnly` | 启用/禁用规则引擎 |
| `SecAuditEngine On/Off/RelevantOnly` | 配置审计日志范围 |
| `SecAuditLog /path/to/modsec_audit.log` | 审计日志文件路径 |
| `SecAuditLogParts ABCDEFHZ` | 要包含的审计日志部分 |
| `SecRequestBodyAccess On` | 检查请求体 |
| `SecResponseBodyAccess On` | 检查响应体 |
| `SecRuleRemoveById <id>` | 按 ID 禁用特定规则 |
| `SecRuleUpdateTargetById <id> "!ARGS:param"` | 从规则中排除参数 |

## 审计日志部分

| 部分 | 内容 |
|---------|----------|
| A | 审计日志头（时间戳、事务 ID） |
| B | 请求头 |
| C | 请求体 |
| E | 响应体 |
| F | 响应头 |
| H | 审计日志尾（规则匹配、分数） |
| Z | 条目结束标记 |

## OWASP CRS 规则 ID 范围

| 范围 | 类别 |
|-------|----------|
| 911xxx | 方法限制 |
| 920xxx | 协议限制 |
| 930xxx | 本地文件包含 |
| 932xxx | 远程代码执行 |
| 941xxx | 跨站脚本（XSS） |
| 942xxx | SQL 注入 |
| 944xxx | Java/Spring 攻击 |
| 949xxx | 入站异常分数阻断 |

## CRS 偏执级别

| 级别 | 描述 |
|-------|-------------|
| PL1 | 默认 — 低误报，覆盖常见攻击 |
| PL2 | 中等 — 添加更多模式，需要少量调整 |
| PL3 | 高 — 积极检测，需要大量调整 |
| PL4 | 极端 — 最大覆盖范围，需要大量调整 |

## 配置示例

```apache
SecRuleEngine DetectionOnly
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABCDEFHZ
SecAuditLogType Serial
SecAuditLog /var/log/modsec_audit.log
```

## 外部参考

- [ModSecurity v3 参考手册](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x))
- [OWASP CRS 文档](https://coreruleset.org/docs/)
- [CRS 调整指南](https://coreruleset.org/docs/concepts/false_positives_tuning/)

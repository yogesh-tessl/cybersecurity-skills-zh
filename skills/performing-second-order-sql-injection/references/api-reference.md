# 二阶 SQL 注入 - API 参考

## 攻击概述

二阶 SQL 注入发生在用户提供的数据存储在数据库中，之后在未经清理的情况下被并入 SQL 查询时。与一阶 SQL 注入不同，注入载荷不在输入点执行，而是在次级执行点执行。

**攻击流程：**
1. 攻击者通过输入表单提交载荷（如用户名注册）
2. 应用程序将载荷安全存储到数据库（参数化 INSERT）
3. 应用程序之后检索存储的值
4. 存储的值在没有清理的情况下被连接到新的 SQL 查询中
5. 注入在次级查询点执行

## SQL 注入模式

| 模式 | 示例 | 风险 |
|---------|---------|------|
| UNION SELECT | `' UNION SELECT password FROM users--` | 数据外泄 |
| 恒真式 | `' OR 1=1--` | 认证绕过 |
| 堆叠查询 | `'; DROP TABLE users--` | 数据销毁 |
| 基于时间的盲注 | `'; WAITFOR DELAY '0:0:5'--` | 数据提取 |
| 基于错误的注入 | `' AND CONVERT(int, @@version)--` | 信息泄露 |

## 代码汇聚点模式（易受攻击的代码）

### Python（危险）
```python
cursor.execute(f"SELECT * FROM orders WHERE user='{username}'")
cursor.execute("SELECT * FROM orders WHERE user='%s'" % username)
```

### Python（安全 - 参数化）
```python
cursor.execute("SELECT * FROM orders WHERE user=%s", (username,))
```

### PHP（危险）
```php
$query = "SELECT * FROM orders WHERE user='" . $username . "'";
```

## 数据库转储格式

Agent 期望以 JSON 格式进行数据库分析：
```json
{
  "users": [
    {"id": 1, "username": "admin", "email": "admin@example.com"},
    {"id": 2, "username": "' UNION SELECT 1,2,3--", "email": "test@test.com"}
  ],
  "comments": [
    {"id": 1, "body": "正常评论"},
    {"id": 2, "body": "'; DROP TABLE users--"}
  ]
}
```

## 数据流追踪

Agent 通过将源代码查询中引用的表/列名与包含注入载荷的表进行匹配，将存储的载荷与代码汇聚点相关联。

## 防御措施

- 在所有地方使用参数化查询（预处理语句）
- 在查询中使用存储数据时应用输出编码
- 实施基于存储过程的数据访问
- 使用自动参数化查询的 ORM
- 在输入时和从数据库检索时都进行数据验证

## 输出模式

```json
{
  "report": "second_order_sql_injection",
  "total_findings": 15,
  "stored_payloads": 5,
  "code_sinks": 8,
  "confirmed_attack_paths": 2,
  "findings": [{"type": "confirmed_attack_path", "severity": "critical"}]
}
```

## CLI 用法

```bash
python agent.py --db-dump database.json --source /app/src --output report.json
```

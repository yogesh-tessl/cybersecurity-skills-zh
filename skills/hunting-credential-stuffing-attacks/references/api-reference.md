# API 参考：狩猎凭据填充攻击

## Pandas 认证日志分析

```python
import pandas as pd

df = pd.read_csv("auth_logs.csv", parse_dates=["timestamp"])
# 列：timestamp、username、source_ip、status、user_agent

# 每个 IP 的失败登录次数
df[df["status"] == "failed"].groupby("source_ip")["username"].nunique()

# 每个账户的失败登录次数（分布式攻击）
df[df["status"] == "failed"].groupby("username")["source_ip"].nunique()

# 登录速率（每分钟尝试次数）
df.set_index("timestamp").resample("1min").count()
```

## 检测阈值

| 指标 | 阈值 | 攻击类型 |
|------|------|---------|
| 每个 IP 的唯一账户数 | > 20 | 凭据填充 |
| 每个账户的唯一 IP 数 | > 5 | 分布式攻击 |
| 每账户尝试次数比 | ~1 | 密码喷洒 |
| N 次失败后成功 | N > 5 | 账户入侵 |
| 单一 UA 占失败 30% 以上 | > 50 次事件 | 自动化工具 |

## Splunk SPL 模式

```spl
--- 凭据填充检测
index=auth status=failed
| stats dc(username) as accounts, count by src_ip
| where accounts > 20

--- 密码喷洒检测
index=auth status=failed
| stats dc(username) as accounts, count by src_ip
| where accounts > 10 AND count <= accounts * 3
```

### 参考资料

- OWASP 凭据填充: https://owasp.org/www-community/attacks/Credential_stuffing
- Splunk 认证分析: https://docs.splunk.com/Documentation/ES
- pandas: https://pandas.pydata.org/docs/

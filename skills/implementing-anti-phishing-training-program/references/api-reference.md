# API 参考：实施反钓鱼培训计划

## KnowBe4 API

```python
import requests

headers = {"Authorization": "Bearer <API_KEY>"}
base = "https://us.api.knowbe4.com/v1"

# 列出用户
users = requests.get(f"{base}/users", headers=headers).json()

# 获取钓鱼模拟活动结果
campaigns = requests.get(f"{base}/phishing/campaigns", headers=headers).json()

# 获取培训注册情况
enrollments = requests.get(f"{base}/training/enrollments", headers=headers).json()
```

## 关键指标

| 指标 | 目标值 | 计算方式 |
|------|--------|---------|
| 点击率（Click Rate） | < 15% | 已点击 / 总收件人 |
| 提交率（Submit Rate） | < 5% | 已提交凭据 / 总数 |
| 举报率（Report Rate） | > 70% | 已举报 / 总收件人 |
| 完成率（Completion Rate） | > 90% | 已完成 / 已注册 |

## pandas 模拟结果分析

```python
import pandas as pd
df = pd.read_csv("simulation_results.csv", parse_dates=["timestamp"])

# 各部门点击率
dept = df.groupby("department").agg(
    click_rate=("clicked", "mean"),
    report_rate=("reported", "mean"),
)

# 月度趋势
monthly = df.set_index("timestamp").resample("M")["clicked"].mean()
```

## SANS 安全意识成熟度模型等级

| 等级 | 名称 | 描述 |
|------|------|------|
| 1 | 缺失（Non-existent） | 无培训计划 |
| 2 | 合规（Compliance） | 年度例行合规 |
| 3 | 意识（Awareness） | 内容吸引人，定期开展 |
| 4 | 持续（Sustainment） | 推动文化变革 |
| 5 | 度量（Metrics） | 基于风险的持续优化 |

## GoPhish（开源替代方案）

```bash
# 发起活动
curl -X POST https://gophish:3333/api/campaigns \
  -H "Authorization: <API_KEY>" \
  -d '{"name":"Q1-2025","template":{"name":"IT Alert"},"groups":[{"name":"All Staff"}]}'
```

### 参考资料

- KnowBe4 API: https://developer.knowbe4.com/
- GoPhish: https://getgophish.com/
- SANS Security Awareness: https://www.sans.org/security-awareness-training/

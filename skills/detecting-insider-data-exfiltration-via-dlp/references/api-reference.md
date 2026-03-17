# API 参考：通过 DLP 检测内部数据渗出

## pandas 行为分析

```python
import pandas as pd

df = pd.read_csv("activity.csv", parse_dates=["timestamp"])
# 字段：timestamp, user, action, file_path, bytes_transferred, destination

# 每位用户的每日量基线
daily = df.groupby(["user", df["timestamp"].dt.date])["bytes_transferred"].sum()
baseline = daily.groupby("user").agg(["mean", "std"])

# 非工作时间检测
df["hour"] = df["timestamp"].dt.hour
off_hours = df[(df["hour"] < 6) | (df["hour"] >= 22)]

# 批量下载检测
df.set_index("timestamp").groupby("user").resample("1h").size()
```

## 渗出指标

| 指标 | 阈值 | 严重级别 |
|-----------|-----------|----------|
| 量 > 基线 3 倍 | 每用户每日均值 | HIGH |
| 量 > 基线 5 倍 | 每用户每日均值 | CRITICAL |
| 非工作时间事件 | 每用户 > 10 次 | HIGH |
| 批量下载 | > 50 文件/小时 | CRITICAL |
| USB 传输 | 任意量 | HIGH |
| 敏感文件访问 | 模式匹配 | HIGH |

## 敏感文件模式

```python
patterns = [
    r"\.pem$", r"\.key$", r"\.env$",
    r"credentials", r"password", r"\.kdbx$",
    r"financial", r"payroll", r"customer.*data"
]
```

## Microsoft Purview DLP API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
resp = requests.get(
    "https://graph.microsoft.com/v1.0/security/alerts_v2",
    headers=headers,
    params={"$filter": "category eq 'DataLossPrevention'"}
)
```

### 参考资料

- Microsoft Purview DLP: https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp
- pandas: https://pandas.pydata.org/docs/
- UEBA: https://www.gartner.com/en/information-technology/glossary/user-entity-behavior-analytics

# API 参考：使用 Zeek 检测信标模式

## ZAT（Zeek 分析工具）

```python
from zat.log_to_dataframe import LogToDataFrame
from zat import zeek_log_reader
from zat.utils import dataframe_to_matrix

# 将 conn.log 加载到 DataFrame
log_to_df = LogToDataFrame()
conn_df = log_to_df.create_dataframe('/path/to/conn.log')

# 选择特定列
conn_df = log_to_df.create_dataframe('conn.log',
    usecols=['id.orig_h', 'id.resp_h', 'id.resp_p', 'ts', 'duration'])

# 以字典方式逐行读取（流式处理）
reader = zeek_log_reader.ZeekLogReader('conn.log')
for row in reader.readrows():
    print(row)

# 尾随模式（实时监控）
reader = zeek_log_reader.ZeekLogReader('conn.log', tail=True)
for row in reader.readrows():
    process(row)

# 转换为矩阵（用于机器学习）
to_matrix = dataframe_to_matrix.DataFrameToMatrix()
matrix = to_matrix.fit_transform(conn_df[features])
```

## 信标检测数学

```python
import numpy as np

intervals = times.diff().dt.total_seconds().dropna().values
std_dev = np.std(intervals)
mean_val = np.mean(intervals)
cv = std_dev / mean_val  # 变异系数（Coefficient of Variation）
# cv < 0.3 = 可能是信标（相对于间隔抖动低）
```

## 关键 Zeek 日志字段

| 日志 | 关键字段 |
|-----|-----------|
| conn.log | `id.orig_h`, `id.resp_h`, `id.resp_p`, `ts`, `duration`, `orig_bytes` |
| dns.log | `id.orig_h`, `query`, `qtype_name`, `answers`, `ts` |
| ssl.log | `id.orig_h`, `server_name`, `ja3`, `ja3s`, `ts` |

## 使用 ZAT + scikit-learn 进行异常检测

```python
from sklearn.ensemble import IsolationForest
odd_clf = IsolationForest(contamination=0.35)
odd_clf.fit(zeek_matrix)
anomalies = conn_df[odd_clf.predict(zeek_matrix) == -1]
```

### 参考资料

- ZAT: https://github.com/SuperCowPowers/zat
- ZAT 示例: https://supercowpowers.github.io/zat/examples.html
- PyPI 上的 zat: https://pypi.org/project/zat/

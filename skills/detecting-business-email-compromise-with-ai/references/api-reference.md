# API 参考：基于 AI 的 BEC 检测

## NLP 特征提取

| 特征 | 描述 | BEC 信号 |
|------|------|---------|
| urgency_score | 紧迫性词汇占比 | 高 = 可疑 |
| pressure_score | 保密/施压词汇占比 | 高 = 可疑 |
| financial_score | 财务词汇占比 | 高 = 可疑 |
| authority_score | 高管职衔提及占比 | 高 = 可疑 |
| caps_ratio | 大写字符占比 | 高 = 语气强硬 |
| unique_word_ratio | 词汇多样性指标 | 低 = 模板化 |

## scikit-learn 分类流水线

```python
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier

pipeline = Pipeline([
    ("tfidf", TfidfVectorizer(max_features=5000, ngram_range=(1, 2))),
    ("clf", RandomForestClassifier(n_estimators=100, random_state=42))
])
pipeline.fit(X_train, y_train)
predictions = pipeline.predict(X_test)
```

## 写作风格分析（文体测量）

```python
# 通过句子长度分布验证作者身份
import re, math
sentences = re.split(r'[.!?]+', text)
lengths = [len(s.split()) for s in sentences if s.strip()]
mean_len = sum(lengths) / len(lengths)
variance = sum((l - mean_len)**2 for l in lengths) / len(lengths)
std_dev = math.sqrt(variance)
```

## Microsoft Graph API — 可疑邮件规则

```http
GET https://graph.microsoft.com/v1.0/users/{id}/mailFolders/inbox/messageRules
Authorization: Bearer {token}

# 检测转发规则（T1114.003）
GET https://graph.microsoft.com/v1.0/users/{id}/mailFolders/inbox/messageRules?$filter=actions/forwardTo ne null
```

## 冒充信号正则表达式模式

```python
# 移动端签名（制造紧迫借口）
r"sent from my (iphone|ipad|android|mobile)"
# 阻止核实
r"(please|kindly).*(do not|don't).*(reply|respond|call)"
# 不可联系借口
r"(i am|i'm).*(in a meeting|traveling|on a flight)"
# 时间施压
r"(handle|process|complete).*(today|immediately|by end of day)"
```

## CLI 用法

```bash
python agent.py --file email_body.txt
python agent.py --file email_body.txt --baseline-file sender_style.json
```

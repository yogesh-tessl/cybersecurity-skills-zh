# API 参考：GoPhish 钓鱼模拟

## Python gophish 库

### 构造函数
```python
from gophish import Gophish
api = Gophish(api_key, host="https://localhost:3333", verify=False)
```

### 活动（Campaigns）
```python
api.campaigns.get()                    # 列出所有活动
api.campaigns.get(campaign_id=1)       # 获取指定活动
api.campaigns.post(campaign)           # 创建并发起活动
api.campaigns.summary(campaign_id=1)   # 获取活动摘要
api.campaigns.delete(campaign_id=1)    # 删除活动
```

### 模板（Templates）
```python
api.templates.get()                    # 列出模板
api.templates.post(template)           # 创建模板
Template(name="...", subject="...", html="<html>...</html>", text="...")
```

### 目标组（Groups）
```python
api.groups.get()                       # 列出目标组
api.groups.post(group)                 # 创建目标组
Group(name="...", targets=[User(first_name="", last_name="", email="")])
```

### SMTP 配置文件
```python
api.smtp.get()
api.smtp.post(smtp)
SMTP(name="...", from_address="...", host="smtp:587", username="", password="")
```

### 落地页（Landing Pages）
```python
api.pages.get()
api.pages.post(page)
Page(name="...", html="...", capture_credentials=True, redirect_url="")
```

## 活动模型
```python
Campaign(
    name="Q1 Test",
    template=Template(name="Existing Template"),
    page=Page(name="Existing Page"),
    smtp=SMTP(name="Existing Profile"),
    groups=[Group(name="Existing Group")],
    url="https://phish.example.com",
    launch_date="2024-01-15T09:00:00+00:00"  # ISO8601 格式
)
```

## 结果状态
| 状态 | 含义 |
|------|------|
| Email Sent | 邮件已投递 |
| Email Opened | 追踪像素已加载 |
| Clicked Link | 钓鱼 URL 被点击 |
| Submitted Data | 凭据已填写提交 |
| Reported | 用户举报了钓鱼邮件 |

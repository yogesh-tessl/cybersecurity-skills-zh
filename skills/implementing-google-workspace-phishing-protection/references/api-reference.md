# API 参考：实施 Google Workspace 钓鱼防护

## 管理控制台路径

```
Admin Console > Apps > Google Workspace > Gmail > Safety
```

## Gmail 安全控制项

| 控制项 | 类别 | 缺失风险 |
|--------|------|---------|
| 防止相似域名欺骗 | 欺骗防护 | HIGH |
| 防止员工姓名欺骗 | 欺骗防护 | HIGH |
| 防止入站域名欺骗 | 欺骗防护 | CRITICAL |
| 增强投递前扫描 | 内容扫描 | HIGH |
| 附件保护（加密/脚本）| 附件 | HIGH |
| 识别缩短 URL 背后的链接 | 链接 | MEDIUM |
| 显示未认证邮件警告 | 警告 | MEDIUM |
| 增强安全浏览（Enhanced Safe Browsing）| 浏览 | HIGH |

## Admin SDK Directory API（GAM）

```bash
# 列出 Gmail 设置
gam print gmailsettings domain example.com
# 列出启用了高级保护计划的用户
gam print users query "isAdvancedProtectionProgram=true"
```

## Google Workspace Alert Center API

```python
from google.oauth2 import service_account
from googleapiclient.discovery import build
creds = service_account.Credentials.from_service_account_file("sa.json",
    scopes=["https://www.googleapis.com/auth/apps.alerts"])
service = build("alertcenter", "v1beta1", credentials=creds)
alerts = service.alerts().list().execute()
```

## 欺骗检测推荐处置动作

| 检测类型 | 处置动作 |
|---------|---------|
| 相似域名欺骗 | 隔离 |
| 员工姓名欺骗 | 显示警告并移至垃圾邮件 |
| 入站域名欺骗 | 隔离 |
| 未认证邮件 | 显示警告横幅 |

### 参考资料

- Google Workspace Admin Help - Phishing: https://support.google.com/a/answer/9157861
- Advanced Protection Program: https://landing.google.com/advancedprotection/
- Gmail Safety Settings: https://support.google.com/a/answer/7380368

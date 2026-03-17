# API 参考：实施移动应用管理

## Microsoft Intune MAM API（Graph）

```python
import requests
headers = {"Authorization": "Bearer <token>"}
# 列出 MAM 策略
policies = requests.get(
    "https://graph.microsoft.com/v1.0/deviceAppManagement/managedAppPolicies",
    headers=headers).json()
# 列出托管应用
apps = requests.get(
    "https://graph.microsoft.com/v1.0/deviceAppManagement/managedAppRegistrations",
    headers=headers).json()
```

## MAM 策略设置

| 设置 | 推荐值 | 描述 |
|------|--------|------|
| pinRequired | true | 要求应用 PIN |
| encryptAppData | true | 加密应用数据 |
| dataBackupBlocked | true | 阻断 iCloud/Google 备份 |
| screenCaptureBlocked | true | 阻断截图 |
| managedBrowserRequired | true | 强制使用托管浏览器 |
| maxPinRetries | 5 | 超过失败次数后擦除 |

## 条件启动设置

| 条件 | 操作 | 值 |
|------|------|----|
| 越狱/Root | 阻断 | true |
| 最低 OS 版本 | 警告/阻断 | 16.0 |
| 离线擦除 | 擦除 | 30 天 |
| 最大 PIN 重试 | 擦除 | 5 |

### 参考资料

- Intune MAM: https://learn.microsoft.com/en-us/mem/intune/apps/app-protection-policy
- Graph API MAM: https://learn.microsoft.com/en-us/graph/api/resources/intune-mam-conceptual

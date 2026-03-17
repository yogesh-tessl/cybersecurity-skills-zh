# API 参考：使用 SailPoint 实施身份治理

## SailPoint IdentityNow V3 API

```python
import requests
headers = {"Authorization": "Bearer <token>"}
base = "https://TENANT.api.identitynow.com"

identities = requests.get(f"{base}/v3/search/identities", headers=headers).json()
profiles = requests.get(f"{base}/v3/access-profiles", headers=headers).json()
campaigns = requests.get(f"{base}/v3/campaigns", headers=headers).json()
```

## 关键 API 端点

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/v3/search/identities` | GET | 搜索身份 |
| `/v3/access-profiles` | GET | 列出访问配置文件 |
| `/v3/campaigns` | GET | 认证活动 |
| `/v3/roles` | GET | 列出角色 |
| `/v3/sources` | GET | 列出身份源 |
| `/v3/accounts` | GET | 列出账户 |

## 身份生命周期事件

| 事件 | 触发条件 | SLA |
|-------|---------|-----|
| 入职（Joiner） | HR 新员工 | 24 小时 |
| 调岗（Mover） | 部门/角色变更 | 48 小时 |
| 离职（Leaver） | 终止雇用 | 1 小时 |

## SOD 策略类型

| 类型 | 示例 | 风险 |
|------|---------|------|
| 有毒组合 | AP + AR | HIGH |
| 特权冲突 | 管理员 + 审计员 | CRITICAL |
| 监管要求 | 交易执行 + 合规 | CRITICAL |

## 认证活动状态

| 状态 | 所需操作 |
|--------|--------------|
| STAGED | 尚未开始 |
| ACTIVE | 进行中 |
| COMPLETED | 所有决定已作出 |
| OVERDUE | 已超过截止日期 - 需要升级 |

### 参考资料

- SailPoint IdentityNow API：https://developer.sailpoint.com/docs/api/v3
- SailPoint IIQ：https://community.sailpoint.com/
- NIST 800-53 AC-2：账户管理

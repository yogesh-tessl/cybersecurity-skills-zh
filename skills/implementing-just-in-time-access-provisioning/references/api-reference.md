# API 参考：实施即时访问配置

## Azure AD PIM API（Azure 的 JIT）

```python
import requests
headers = {"Authorization": "Bearer <token>"}
# 激活有资格的角色
requests.post(
    "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests",
    headers=headers,
    json={"action": "selfActivate", "roleDefinitionId": ROLE_ID,
          "directoryScopeId": "/", "justification": "事件响应",
          "scheduleInfo": {"expiration": {"type": "afterDuration", "duration": "PT4H"}}})
```

## JIT 基于风险的审批

| 风险级别 | 审批 | 最大持续时间 |
|-----------|----------|-------------|
| 低 | 自动批准 | 4 小时 |
| 中 | 经理 | 8 小时 |
| 高 | 经理 + 安全团队 | 4 小时 |
| 关键 | CISO + 经理 + 安全团队 | 2 小时 |

## AWS IAM Access Analyzer

```bash
# 查找可转换为 JIT 的未使用权限
aws accessanalyzer list-findings --analyzer-arn ARN --filter '{"status": {"eq": ["ACTIVE"]}}'
```

## CyberArk PAS REST API（JIT 特权访问）

```bash
# 请求 JIT 访问
curl -X POST "https://VAULT/PasswordVault/api/MyRequests" \
  -H "Authorization: $TOKEN" \
  -d '{"AccountId": "ACC_ID", "Reason": "维护", "TicketingSystemName": "ServiceNow"}'
```

## 关键指标

| 指标 | 目标 |
|--------|--------|
| 平均审批时间 | < 15 分钟 |
| 自动批准率 | 40-60%（低风险） |
| 常设权限减少 | > 80% |
| 到期访问自动撤销 | 100% |

### 参考资料

- Azure PIM：https://learn.microsoft.com/en-us/azure/active-directory/privileged-identity-management/
- CyberArk JIT：https://docs.cyberark.com/
- NIST 800-53 AC-6：最小权限

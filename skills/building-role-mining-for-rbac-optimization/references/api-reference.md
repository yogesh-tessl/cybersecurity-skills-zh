# API 参考：RBAC 优化的角色挖掘

## 输入格式（CSV）
```csv
user,entitlement,system
john.doe,read_files,FileServer
john.doe,write_files,FileServer
jane.smith,read_files,FileServer
```

## 角色挖掘算法

### 自底向上挖掘
找出被 >= N 个用户共享的精确权限集。
- 输入：用户-权限矩阵
- 输出：带有精确权限集的候选角色
- 参数：`min_users`（默认：2）

### 自顶向下挖掘（Jaccard 聚类）
按权限相似度对用户进行分组。
```
Jaccard(A, B) = |A ∩ B| / |A ∪ B|
```
- 阈值 >= 0.8：严格相似
- 阈值 >= 0.6：中等聚类

## 优化指标
| 指标 | 描述 |
|--------|-------------|
| 总分配数 | 所有用户-权限对之和 |
| 候选角色数 | 发现的角色数量 |
| 角色覆盖率 | 被分配到候选角色的用户 |
| 每用户平均权限数 | 分配密度 |
| 异常用户数 | 拥有唯一权限的用户 |

## SailPoint IdentityNow 角色挖掘 API
```
POST https://{tenant}.api.identitynow.com/beta/role-mining-sessions
Authorization: Bearer TOKEN
{
  "scope": {"included": {"identityIds": [...]}},
  "minEntitlementPopularity": 2,
  "pruneThreshold": 50
}
```

## SailPoint 角色挖掘状态
```
GET /beta/role-mining-sessions/{sessionId}
GET /beta/role-mining-sessions/{sessionId}/potential-roles
```

## CyberArk Identity 角色优化
```
GET /Roles/GetRoleMembers?name={role}
POST /Roles/OptimizeRoles
{"minUsers": 3, "maxRoles": 50}
```

## NIST RBAC 模型级别
| 级别 | 描述 |
|-------|-------------|
| 核心 RBAC | 用户、角色、权限、会话 |
| 层次化 | 角色继承 |
| 约束型 | 职责分离（SoD） |
| 对称型 | 权限-角色审查 |

# API 参考：Saviynt 访问重认证

## Saviynt EIC REST API v5

### 认证
```python
POST /ECM/api/login
请求体: {"username": "admin", "password": "pass"}
返回: {"access_token": "...", "token_type": "Bearer"}
```

### 认证端点
| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| POST | `/ECM/api/v5/listCertification` | 列出活动 |
| POST | `/ECM/api/v5/getCertificationDetails` | 活动统计信息 |
| POST | `/ECM/api/v5/getCertificationItems` | 获取审查项目 |
| POST | `/ECM/api/v5/certifyItems` | 认证/撤销项目 |

### listCertification 请求体
| 字段 | 描述 |
|-------|-------------|
| `certificationstatus` | `active`（活跃）、`completed`（完成）、`expired`（已过期） |
| `max` | 每页最大结果数 |
| `offset` | 分页偏移量 |

### 认证项目字段
| 字段 | 描述 |
|-------|-------------|
| `username` | 被审查的身份 |
| `entitlement_value` | 被审查的访问权限 |
| `risk_score` | 计算的风险值（0-10） |
| `last_used_date` | 最后访问使用日期 |
| `peer_group_match` | 同组成员是否具有相同访问权限 |

### certifyItems 操作
| 操作 | 描述 |
|--------|-------------|
| `certify` | 批准继续访问 |
| `revoke` | 移除访问 |
| `consult` | 请求额外审查人输入 |

### 活动类型
| 类型 | 触发方式 |
|------|---------|
| 用户经理 | 经理审查直属下属 |
| 应用所有者 | 应用所有者审查所有用户 |
| 权限所有者 | 权限所有者审查持有者 |
| 基于事件 | 由角色/部门变更触发 |

## 参考资料
- Saviynt REST API: https://docs.saviyntcloud.com/
- Saviynt 认证: https://docs.saviyntcloud.com/bundle/EIC-Admin-v24x/

# API 参考：访问审查和认证

## CSV 输入格式
```csv
username,entitlement,application,manager,status,last_used,risk_score
jsmith,Admin,SAP,mjones,active,2025-01-15T00:00:00Z,8
```

## SoD 规则 JSON 格式
```json
[{"name": "Finance SoD", "role_a": "AP_Approver", "role_b": "AP_Creator"}]
```

## 关键审查检查项
| 检查项 | 描述 | 严重性 |
|-------|-------------|----------|
| 孤立账户 | 无经理或已离职状态 | 高 |
| SoD 违规 | 持有冲突权限 | 严重 |
| 过度访问 | 权限数量超过阈值 | 中 |
| 过期权限 | 超过保留期未使用 | 中 |

## 合规框架
| 框架 | 要求 |
|-----------|-------------|
| SOX Section 404 | 财务系统的定期访问审查 |
| SOC 2 CC6.1 | 逻辑访问控制与审查 |
| HIPAA 164.312(a) | 访问授权与审查 |
| PCI DSS 7.2 | 基于知悉需要限制访问 |

## 审查活动设计
| 参数 | 最佳实践 |
|-----------|---------------|
| 频率 | 特权访问每季度，标准访问每半年 |
| 审查员 | 直属经理 + 应用所有者 |
| 升级 | 14 天无响应则自动撤销 |
| 证据 | 导出带时间戳和审查员 ID 的决策 |

## 参考资料
- NIST SP 800-53 AC-6: https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
- ISACA 访问审查: https://www.isaca.org/

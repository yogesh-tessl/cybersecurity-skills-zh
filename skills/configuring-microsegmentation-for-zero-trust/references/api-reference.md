# 零信任微隔离 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| boto3 | `pip install boto3` | AWS 安全组审计 |
| requests | `pip install requests` | Illumio / Guardicore API 客户端 |

## 关键 boto3 EC2 方法

| 方法 | 描述 |
|--------|-------------|
| `describe_security_groups()` | 列出含入站/出站规则的安全组 |
| `authorize_security_group_ingress()` | 添加入站规则 |
| `revoke_security_group_ingress()` | 删除入站规则 |

## Illumio PCE API 端点

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/api/v2/orgs/{id}/workloads` | 列出受管工作负载 |
| GET | `/api/v2/orgs/{id}/sec_policy/draft/rule_sets` | 列出规则集 |
| PUT | `/api/v2/orgs/{id}/workloads/{id}` | 更新工作负载执行模式 |

## 分段执行模式

| 模式 | 描述 |
|------|-------------|
| 仅可见性 | 监控流量而不阻断 |
| 选择性 | 阻断特定流量，允许其余 |
| 完全 | 默认拒绝，按策略允许（零信任） |

## 外部参考资料

- [Illumio API 指南](https://docs.illumio.com/core/23.5/API-Reference/index.html)
- [NIST SP 800-207 零信任架构](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [AWS 安全组最佳实践](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)

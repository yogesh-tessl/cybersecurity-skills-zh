# Kubernetes RBAC 配置模板

## 命名空间 RBAC 矩阵
| 命名空间 | 集群管理员 | 命名空间管理员 | 开发人员 | 查看者 | CI/CD SA |
|-----------|--------------|-----------------|-----------|--------|----------|
| production | 2 用户 | 2 用户 | 0 | 5 用户 | 1 SA |
| staging | 2 用户 | 3 用户 | 5 用户 | 3 用户 | 1 SA |
| development | 2 用户 | 5 用户 | 10 用户 | 0 | 1 SA |

## 角色定义
| 角色名称 | 范围 | 资源 | 操作 | 使用场景 |
|-----------|-------|-----------|-------|----------|
| namespace-admin | 命名空间 | * | *（命名空间内） | 命名空间完全控制 |
| developer | 命名空间 | pods、deployments、services、configmaps | get、list、create、update、delete | 工作负载管理 |
| viewer | 命名空间 | pods、deployments、services、configmaps | get、list、watch | 只读监控 |
| secret-reader | 命名空间 | secrets | get、list | 应用 Secret 访问 |
| ci-deployer | 命名空间 | deployments、services、configmaps | get、list、create、update、patch | CI/CD 流水线 |

## 服务账户清单
| 服务账户 | 命名空间 | 绑定角色 | automountToken | 用途 |
|-----------------|-----------|------------|----------------|---------|
| | | | | |

## 审计策略配置
- [ ] 记录 RBAC 资源的所有创建/更新/删除操作（RequestResponse 级别）
- [ ] 记录所有 pod exec/attach 事件
- [ ] 记录所有 Secret 访问事件
- [ ] 将审计日志转发至 SIEM
- [ ] 对 ClusterRoleBinding 变更发出告警

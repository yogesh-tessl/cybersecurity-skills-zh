# 工作流程 - RBAC 加固

## 加固工作流程
1. 审计所有现有 ClusterRoleBinding 和 RoleBinding
2. 识别过度授权账户（cluster-admin 滥用扩散）
3. 创建具有最小所需权限的命名空间级 Role
4. 将工作负载迁移到专用服务账户
5. 在默认服务账户上禁用 automountServiceAccountToken
6. 集成 OIDC 进行用户身份验证
7. 部署 RBAC 监控和告警
8. 安排每季度 RBAC 审查

## 持续合规
- 每周：使用 rbac-lookup 自动化 RBAC 审计
- 每月：审查过去 30 天内创建的新 RoleBinding
- 每季度：与利益相关方签署确认的完整访问权限审查
- 每年：渗透测试 RBAC 边界

# 标准 - Kubernetes RBAC 加固

## CIS Kubernetes Benchmark v1.9
- 5.1.1：确保 cluster-admin 角色仅在必要时使用
- 5.1.2：最小化对 secrets 的访问
- 5.1.3：最小化在 Roles 和 ClusterRoles 中使用通配符
- 5.1.4：最小化创建 Pod 的访问权限
- 5.1.5：确保默认服务账户未被主动使用
- 5.1.6：确保服务账户令牌仅在必要时挂载

## NIST SP 800-190
- 第 3.4 节：编排器（Orchestrator）安全 -- 访问控制加固
- 第 4.4 节：编排器漏洞的对策

## MITRE ATT&CK
- T1078.004：有效账户：云账户 -- 被攻陷的服务账户
- T1098：账户操控 -- RBAC 权限提升
- T1069：权限组发现 -- 枚举 RBAC 绑定关系

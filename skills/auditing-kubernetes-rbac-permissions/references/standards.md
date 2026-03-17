# 标准参考 - RBAC 审计

## CIS Kubernetes Benchmark v1.8 - 第 5.1 节

- 5.1.1：确保 cluster-admin 角色仅在必要时使用
- 5.1.2：最小化对 Secret 的访问权限
- 5.1.3：最小化在 Role 和 ClusterRole 中使用通配符
- 5.1.4：最小化创建 Pod 的权限
- 5.1.5：确保默认服务账户不被主动使用
- 5.1.6：确保在不需要时不挂载 Service Account Token
- 5.1.7：避免使用 system:masters 用户组
- 5.1.8：限制 Bind、Impersonate 和 Escalate 权限的使用

## NIST SP 800-53 AC 控制项

- AC-2：账户管理（Account Management）
- AC-3：访问强制执行（Access Enforcement）
- AC-6：最小权限（Least Privilege）
- AC-6(1)：授权访问安全功能
- AC-6(5)：特权账户（Privileged Accounts）

## 危险 RBAC 权限组合

| 动词（Verbs） | 资源（Resources） | 风险级别 |
|--------------|------------------|---------|
| * | * | CRITICAL - 等同于 cluster-admin |
| create | pods | HIGH - 可部署特权 Pod |
| create | pods/exec | HIGH - 可 exec 进入任意 Pod |
| get, list | secrets | HIGH - 可读取所有 Secret |
| create | clusterrolebindings | CRITICAL - 权限提升（Privilege Escalation） |
| impersonate | users, groups, serviceaccounts | CRITICAL - 身份伪冒（Identity Theft） |
| escalate | roles, clusterroles | CRITICAL - RBAC 权限提升 |
| bind | roles, clusterroles | HIGH - 可创建角色绑定 |
| create | deployments | MEDIUM - 可部署工作负载 |
| delete | pods, nodes | HIGH - 拒绝服务（Denial of Service） |

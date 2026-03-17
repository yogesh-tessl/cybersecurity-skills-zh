# Kubernetes RBAC 工作流程

## 工作流程 1：新团队上线
1. 为该团队创建专用命名空间
2. 在命名空间中创建 ResourceQuota 和 LimitRange
3. 创建 NetworkPolicy 隔离命名空间流量
4. 根据团队成员角色（admin、developer、viewer）设计 Role
5. 创建映射到 OIDC 群组的 RoleBinding
6. 为 CI/CD 创建专用服务账户
7. 使用 `kubectl auth can-i` 测试每个角色的访问权限
8. 记录命名空间所有权和联系人

## 工作流程 2：RBAC 审计
1. 列出所有 ClusterRoleBinding：`kubectl get clusterrolebindings -o wide`
2. 识别绑定至 cluster-admin 角色的绑定
3. 审查每个 cluster-admin 绑定的必要性
4. 检查自定义角色中的通配符权限
5. 验证服务账户拥有最小化权限
6. 测试 Pod 逃逸场景（exec、特权容器）
7. 生成含调查结果的合规报告

## 工作流程 3：防止权限提升
1. 限制可以创建/修改 Role 和 RoleBinding 的用户
2. 防止使用 escalate 动词（仅 cluster-admin 应拥有）
3. 为非管理员用户阻止 bind 动词
4. 防止使用 impersonate 动词
5. 使用准入控制器（OPA Gatekeeper）进行策略执行
6. 监控审计日志中的 RBAC 修改尝试

## 工作流程 4：服务账户加固
1. 列出所有服务账户：`kubectl get sa --all-namespaces`
2. 识别绑定了 ClusterRole 的服务账户
3. 移除不必要的 ClusterRoleBinding
4. 在命名空间默认 SA 中设置 automountServiceAccountToken: false
5. 为每个应用创建具有最小角色的专用服务账户
6. 使用短期有效的 projected 服务账户令牌
